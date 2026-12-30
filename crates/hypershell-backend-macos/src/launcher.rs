use crate::seatbelt::LaunchPlan;
use hypershell_core::{
    backend::{
        CapturedStream, OutputStream, Stage, TaskControl, TaskOutcome, TaskSignal, TaskStop,
    },
    execution::{ExecutionError, TerminationReason},
    unix_capture::{drain, nonblocking, Readiness},
};
use serde_json::json;
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::{Child, Command, Stdio},
    sync::{
        mpsc::{sync_channel, SyncSender, TrySendError},
        Mutex, MutexGuard, TryLockError,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Default)]
pub(super) struct Launcher {
    gate: Mutex<()>,
    waiters: Mutex<VecDeque<(thread::ThreadId, SyncSender<()>)>>,
}

// A waiting turn removes itself on cancellation or unwind. An admitted turn owns
// the original gate through process-group cleanup, including early returns.
struct Turn<'a> {
    launcher: &'a Launcher,
    control: &'a TaskControl,
    guard: Option<MutexGuard<'a, ()>>,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut queue = self
            .launcher
            .waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(guard) = self.guard.take() {
            drop(guard);
        } else {
            self.control.set_stop_waker(None);
            let id = thread::current().id();
            let first = queue.front().is_some_and(|w| w.0 == id);
            queue.retain(|w| w.0 != id);
            if !first {
                return;
            }
        }
        while let Some((_, wake)) = queue.front() {
            // A full channel already has a wake pending.
            if !matches!(wake.try_send(()), Err(TrySendError::Disconnected(_))) {
                break;
            }
            queue.pop_front();
        }
    }
}

impl Launcher {
    fn enter<'a>(&'a self, control: &'a TaskControl) -> Result<Option<Turn<'a>>, ExecutionError> {
        let mut turn = Turn {
            launcher: self,
            control,
            guard: None,
        };
        let id = thread::current().id();
        let mut receiver = None;
        loop {
            // Serialize registration with gate release. Never block on the gate
            // under this lock: the running turn needs it to wake the next one.
            let mut queue = self
                .waiters
                .lock()
                .map_err(|_| ExecutionError::WorkerStopped)?;
            if queue.front().is_none_or(|w| w.0 == id) {
                match self.gate.try_lock() {
                    Ok(guard) => {
                        turn.guard = Some(guard);
                        if receiver.is_some() {
                            queue.pop_front();
                            control.set_stop_waker(None);
                        }
                        return Ok(Some(turn));
                    }
                    Err(TryLockError::Poisoned(_)) => return Err(ExecutionError::WorkerStopped),
                    Err(TryLockError::WouldBlock) => {}
                }
            }
            let wake = receiver.get_or_insert_with(|| {
                let (tx, rx) = sync_channel(1);
                control.set_stop_waker(Some(tx.clone()));
                queue.push_back((id, tx));
                rx
            });
            drop(queue);
            if control.stop_reason().is_some() {
                return Ok(None);
            }
            wake.recv().map_err(|_| ExecutionError::WorkerStopped)?;
        }
    }

    pub fn execute(
        &self,
        plan: &mut LaunchPlan,
        control: &TaskControl,
    ) -> Result<TaskOutcome, ExecutionError> {
        let queued = Instant::now();
        let turn = self.enter(control)?;
        let queue_duration = queued.elapsed();
        if let Some(stop) = control.stop_reason() {
            let reason = stop_reason(stop);
            return Ok(TaskOutcome {
                pid: None,
                exit_code: exit_code(&reason),
                reason,
                stdout: Vec::new(),
                stderr: Vec::new(),
                elapsed: Duration::ZERO,
                queue_duration,
                cleanup_completed: true,
                details: json!({"enforcement_installed": false}),
            });
        }
        let _turn = turn.ok_or(ExecutionError::WorkerStopped)?;
        let mut fds = [0; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut ready = unsafe { File::from_raw_fd(fds[0]) };
        let notify = unsafe { File::from_raw_fd(fds[1]) };
        nonblocking(ready.as_raw_fd())?;
        for fd in [ready.as_raw_fd(), notify.as_raw_fd()] {
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg("__seatbelt_exec")
            .arg(&plan.profile)
            .arg(&plan.executable)
            .args(&plan.spec.argv)
            .current_dir(&plan.spec.cwd)
            .env_clear()
            .envs(plan.spec.env.iter().map(|(key, value)| {
                let mut name = std::ffi::OsString::from(super::seatbelt::TARGET_ENV_PREFIX);
                name.push(key);
                (name, value)
            }))
            .stdin(match plan.spec.stdin.as_deref() {
                Some(data) => Stdio::from(crate::input::stdin_file(data)?),
                None => Stdio::null(),
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let read_fd = ready.as_raw_fd();
        let write_fd = notify.as_raw_fd();
        let umask = plan.spec.umask as libc::mode_t;
        unsafe {
            cmd.pre_exec(move || {
                libc::umask(umask);
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                libc::close(read_fd);
                if write_fd != 3 && libc::dup2(write_fd, 3) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if write_fd != 3 {
                    libc::close(write_fd);
                }
                if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = match cmd.spawn() {
            Ok(child) => child,
            Err(error) => {
                return Ok(TaskOutcome {
                    pid: None,
                    reason: TerminationReason::SetupFailed {
                        stage: Stage::Chdir,
                        errno: error.raw_os_error().unwrap_or(libc::EIO),
                    },
                    exit_code: 125,
                    stdout: vec![],
                    stderr: vec![],
                    elapsed: Duration::ZERO,
                    queue_duration,
                    cleanup_completed: true,
                    details: json!({"enforcement_installed": false}),
                });
            }
        };
        plan.active = true;
        drop(notify);
        let mut child = ChildGuard {
            child,
            reaped: false,
        };
        let pid = child.child.id();
        let stdout = child.child.stdout.take().unwrap();
        let stderr = child.child.stderr.take().unwrap();
        nonblocking(stdout.as_raw_fd())?;
        nonblocking(stderr.as_raw_fd())?;
        let start = Instant::now();
        let mut handshake = Vec::new();
        let mut out = CapturedStream::default();
        let mut err = CapturedStream::default();
        let mut exceeded = false;
        let limit = control.output_limit();
        // Core already combined the optional policy deadline and the job timeout.
        let timeout = control.timeout();
        let stdout_max = plan.spec.stdout_max;
        let stderr_max = plan.spec.stderr_max;
        let pump = |out: &mut CapturedStream,
                    err: &mut CapturedStream,
                    exceeded: &mut bool|
         -> io::Result<usize> {
            let mut consumed = drain(
                stdout.as_raw_fd(),
                limit
                    .saturating_sub(out.len() + err.len())
                    .min(stdout_max.saturating_sub(out.len())),
                exceeded,
                |bytes| out.append(Some(control), OutputStream::Stdout, bytes),
            )?;
            if !*exceeded {
                consumed += drain(
                    stderr.as_raw_fd(),
                    limit
                        .saturating_sub(out.len() + err.len())
                        .min(stderr_max.saturating_sub(err.len())),
                    exceeded,
                    |bytes| err.append(Some(control), OutputStream::Stderr, bytes),
                )?;
            }
            Ok(consumed)
        };
        let mut started_at: Option<Instant> = None;
        let mut eof = false;
        let mut confirmed_setup_failure = false;
        let exit = super::probe::exit_notification(pid)?;
        let mut readiness = Readiness::new([
            stdout.as_raw_fd(),
            stderr.as_raw_fd(),
            ready.as_raw_fd(),
            exit.as_raw_fd(),
        ]);
        let reason = loop {
            if !eof {
                let mut buffer = [0; 32];
                match ready.read(&mut buffer) {
                    Ok(0) => eof = true,
                    Ok(n) => {
                        if handshake.len() + n > 8 {
                            return Err(ExecutionError::Rejected("invalid exec handshake".into()));
                        }
                        handshake.extend_from_slice(&buffer[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
                if eof && handshake == b"R" {
                    control.mark_started(pid);
                    started_at = Some(Instant::now());
                } else if eof {
                    confirmed_setup_failure = handshake.len() == 6 && handshake.starts_with(b"RE");
                    break TerminationReason::SetupFailed {
                        stage: Stage::Exec,
                        errno: if confirmed_setup_failure {
                            i32::from_ne_bytes(handshake[2..6].try_into().unwrap())
                        } else {
                            libc::EPERM
                        },
                    };
                }
            }
            pump(&mut out, &mut err, &mut exceeded)?;
            if exceeded {
                break TerminationReason::OutputLimit;
            }
            if let Some(stop) = control.stop_reason() {
                break stop_reason(stop);
            }
            for signal in control.take_signals() {
                let signal = match signal {
                    TaskSignal::Interrupt => libc::SIGINT,
                    TaskSignal::Terminate => libc::SIGTERM,
                    TaskSignal::WindowChanged => continue,
                };
                unsafe {
                    libc::kill(-(pid as i32), signal);
                }
            }
            if started_at
                .zip(timeout)
                .is_some_and(|(at, limit)| at.elapsed() >= limit)
            {
                break TerminationReason::Timeout;
            }
            if started_at.is_none() && start.elapsed() > Duration::from_secs(3) {
                break TerminationReason::SetupFailed {
                    stage: Stage::Ready,
                    errno: libc::ETIMEDOUT,
                };
            }
            if started_at.is_some() && exited(pid)? {
                break TerminationReason::Exited { code: 0 };
            }
            readiness.wait(if let Some(at) = started_at {
                timeout.map(|t| t.saturating_sub(at.elapsed()))
            } else {
                Some(Duration::from_secs(3).saturating_sub(start.elapsed()))
            })?;
        };
        // Signal while the unreaped leader still pins this process-group number.
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
        let status = child.child.wait()?;
        child.reaped = true;
        // The group-number probe below runs after the leader is reaped and the
        // freed group number is no longer pinned. It is only needed when the
        // policy allows forks: then surviving descendants must be awaited
        // until the whole group is gone. When the policy denies process-fork
        // the reaped leader was the only member the group could ever have, so
        // the group is already empty and probing would only race with the
        // kernel handing the freed number to an unrelated process group:
        // kill(-pgid, 0) then reports EPERM from a foreign-credential member
        // and fails a job whose cleanup is actually confirmed.
        if plan.descendants_possible {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if unsafe { libc::kill(-(pid as i32), 0) } != 0 {
                    let error = io::Error::last_os_error();
                    match error.raw_os_error() {
                        Some(libc::ESRCH) => break,
                        Some(libc::EINTR) => continue,
                        _ => {
                            return Err(io::Error::other(format!(
                                "process group cleanup unconfirmed; scratch retained: {error}"
                            ))
                            .into());
                        }
                    }
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::other(
                        "process group cleanup unconfirmed; scratch retained",
                    )
                    .into());
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        while !exceeded && pump(&mut out, &mut err, &mut exceeded)? > 0 {}
        let reason = if matches!(reason, TerminationReason::Exited { .. }) {
            if let Some(code) = status.code() {
                TerminationReason::Exited { code }
            } else {
                TerminationReason::Signaled {
                    signal: status.signal().unwrap_or(libc::SIGKILL),
                }
            }
        } else {
            reason
        };
        let reason = if exceeded
            && matches!(
                reason,
                TerminationReason::Exited { .. } | TerminationReason::Signaled { .. }
            ) {
            TerminationReason::OutputLimit
        } else {
            reason
        };
        let exit_code = exit_code(&reason);
        if confirmed_setup_failure {
            // The helper reported failure before entering payload code, and
            // the group is gone. Its prepared scratch can be discarded.
            plan.active = false;
        }
        if started_at.is_some() && !plan.descendants_possible {
            // The policy denies process-fork, so no descendant can escape the
            // process group; the empty group is authoritative and the scratch
            // is safe to discard.
            plan.active = false;
        }
        Ok(TaskOutcome {
            pid: started_at.map(|_| pid),
            reason,
            exit_code,
            stdout: out.take_local(),
            stderr: err.take_local(),
            elapsed: started_at.unwrap_or(start).elapsed(),
            queue_duration,
            // The backend guarantees process-group cleanup. Scratch stays
            // pinned on disk when descendants may have left the group.
            cleanup_completed: started_at.is_some() || confirmed_setup_failure,
            details: json!({
                "enforcement_installed": started_at.is_some(),
                "process_group_reaped": true,
                "descendant_cleanup": if started_at.is_none() {
                    "no_payload"
                } else if plan.descendants_possible {
                    "unconfirmed"
                } else {
                    "not_applicable_no_fork"
                },
                "scratch_retained": plan.active,
                "payload_exit_code": exit_code,
            }),
        })
    }
}

fn exit_code(reason: &TerminationReason) -> i32 {
    match reason {
        TerminationReason::Exited { code } => *code,
        TerminationReason::Signaled { signal } => 128 + signal,
        TerminationReason::Timeout => 124,
        TerminationReason::Killed | TerminationReason::Revoked => 128 + libc::SIGKILL,
        TerminationReason::SetupFailed {
            stage: Stage::Exec,
            errno: libc::ENOENT,
        } => 127,
        TerminationReason::SetupFailed {
            stage: Stage::Exec,
            errno: libc::EPERM | libc::EACCES,
        } => 126,
        _ => 125,
    }
}

fn stop_reason(stop: TaskStop) -> TerminationReason {
    match stop {
        TaskStop::Killed => TerminationReason::Killed,
        TaskStop::Revoked => TerminationReason::Revoked,
    }
}

pub(super) struct ChildGuard {
    pub(super) child: Child,
    pub(super) reaped: bool,
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !self.reaped {
            unsafe {
                libc::kill(-(self.child.id() as i32), libc::SIGKILL);
            }
            let _ = self.child.wait();
        }
    }
}

fn exited(pid: u32) -> io::Result<bool> {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::waitid(
            libc::P_PID,
            pid,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(info.si_pid != 0)
}
/// Fresh helper: close inherited FDs, apply Seatbelt, then confirm target exec.
pub fn exec_helper(argv: &[std::ffi::OsString]) -> ! {
    if unsafe { libc::fcntl(3, libc::F_GETFD) } < 0 {
        std::process::exit(125);
    }
    let mut notify = unsafe { File::from_raw_fd(3) };
    close_inherited_fds(3).unwrap_or_else(|_| std::process::exit(125));
    let setup = (|| {
        use std::os::unix::ffi::OsStrExt;
        if argv.len() < 3 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let profile = std::ffi::CString::new(argv[0].as_bytes())
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        super::seatbelt::apply(&profile)?;
        if unsafe { libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    setup.unwrap_or_else(|error| helper_failed(&mut notify, error, false));
    if notify.write_all(b"R").is_err() {
        std::process::exit(125);
    }
    // Payload-controlled loader/runtime variables only reach the confined target.
    let error = Command::new(&argv[1])
        .arg0(&argv[2])
        .args(&argv[3..])
        .env_clear()
        .envs(std::env::vars_os().filter_map(|(key, value)| {
            use std::os::unix::ffi::{OsStrExt, OsStringExt};
            let name = key
                .as_bytes()
                .strip_prefix(super::seatbelt::TARGET_ENV_PREFIX.as_bytes())?;
            Some((std::ffi::OsString::from_vec(name.to_vec()), value))
        }))
        .exec();
    helper_failed(&mut notify, error, true)
}

fn helper_failed(notify: &mut File, error: io::Error, ready: bool) -> ! {
    eprintln!("hypershell helper: {error}");
    let mut frame = *b"RE\0\0\0\0";
    frame[2..].copy_from_slice(&error.raw_os_error().unwrap_or(libc::EPERM).to_ne_bytes());
    let _ = notify.write_all(&frame[usize::from(ready)..]);
    std::process::exit(126)
}

pub(super) fn close_inherited_fds(keep_through: i32) -> io::Result<()> {
    // std::Command closes its own pipes, but does not close caller-inherited FDs.
    // Enumerate first so closing cannot invalidate the directory iterator.
    let inherited = std::fs::read_dir("/dev/fd").and_then(|entries| {
        entries
            .map(|entry| entry.map(|e| e.file_name().to_string_lossy().parse::<i32>().ok()))
            .collect::<io::Result<Vec<_>>>()
    });
    let inherited = inherited?;
    for fd in inherited
        .into_iter()
        .flatten()
        .filter(|fd| *fd > keep_through)
    {
        unsafe {
            libc::close(fd);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        mpsc::{channel, Receiver, TryRecvError},
        Arc,
    };

    const WAIT: Duration = Duration::from_secs(2);

    fn task() -> Arc<TaskControl> {
        Arc::new(TaskControl::new(None, 0, false))
    }

    fn enqueue(
        launcher: &Arc<Launcher>,
        task: &Arc<TaskControl>,
    ) -> Receiver<Result<bool, ExecutionError>> {
        let (tx, rx) = channel();
        let launcher = Arc::clone(launcher);
        let task = Arc::clone(task);
        thread::spawn(move || {
            let result = launcher
                .enter(&task)
                .map(|turn| turn.is_some() && task.stop_reason().is_none());
            tx.send(result).unwrap();
        });
        rx
    }

    fn wait_for_queue(launcher: &Launcher, count: usize) {
        let deadline = Instant::now() + WAIT;
        while launcher.waiters.lock().unwrap().len() != count {
            assert!(Instant::now() < deadline, "expected {count} waiting tasks");
            thread::yield_now();
        }
    }

    #[test]
    fn stop_before_registration_preserves_the_first_reason() {
        let launcher = Arc::new(Launcher::default());
        let active = task();
        let _turn = launcher.enter(&active).unwrap().unwrap();
        let queued = task();
        queued.request_stop(TaskStop::Revoked);
        queued.request_stop(TaskStop::Killed);
        assert!(!enqueue(&launcher, &queued)
            .recv_timeout(WAIT)
            .unwrap()
            .unwrap());
        assert_eq!(queued.stop_reason(), Some(TaskStop::Revoked));
        assert!(launcher.waiters.lock().unwrap().is_empty());
    }

    #[test]
    fn cancelling_a_non_head_waiter_does_not_require_gate_release() {
        let launcher = Arc::new(Launcher::default());
        let active = task();
        let turn = launcher.enter(&active).unwrap().unwrap();
        let first = enqueue(&launcher, &task());
        wait_for_queue(&launcher, 1);
        let tail = task();
        let last = enqueue(&launcher, &tail);
        wait_for_queue(&launcher, 2);

        tail.request_stop(TaskStop::Killed);
        assert!(!last.recv_timeout(WAIT).unwrap().unwrap());
        assert_eq!(launcher.waiters.lock().unwrap().len(), 1);
        assert!(matches!(first.try_recv(), Err(TryRecvError::Empty)));

        drop(turn);
        assert!(first.recv_timeout(WAIT).unwrap().unwrap());
        assert!(launcher.waiters.lock().unwrap().is_empty());
    }

    #[test]
    fn cancelling_the_head_during_handoff_does_not_strand_the_next_task() {
        let launcher = Arc::new(Launcher::default());
        let active = task();
        let turn = launcher.enter(&active).unwrap().unwrap();
        let head = task();
        let first = enqueue(&launcher, &head);
        wait_for_queue(&launcher, 1);
        let next = enqueue(&launcher, &task());
        wait_for_queue(&launcher, 2);
        head.request_stop(TaskStop::Killed);
        drop(turn);
        assert!(!first.recv_timeout(WAIT).unwrap().unwrap());
        assert!(next.recv_timeout(WAIT).unwrap().unwrap());
        assert!(launcher.waiters.lock().unwrap().is_empty());
    }

    #[test]
    fn poisoned_gate_wakes_all_waiters_and_fails_closed() {
        let launcher = Arc::new(Launcher::default());
        let active = task();
        let turn = launcher.enter(&active).unwrap().unwrap();
        let waiting = [enqueue(&launcher, &task()), enqueue(&launcher, &task())];
        wait_for_queue(&launcher, 2);
        let failure = std::panic::catch_unwind(move || {
            let _turn = turn;
            panic!("active launcher failed");
        });
        assert!(failure.is_err());
        for result in waiting {
            assert!(matches!(
                result.recv_timeout(WAIT).unwrap(),
                Err(ExecutionError::WorkerStopped)
            ));
        }
        assert!(launcher.waiters.lock().unwrap().is_empty());
    }
}
