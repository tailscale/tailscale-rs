use alloc::{boxed::Box, sync::Arc};
use core::any::Any;

use smol_str::SmolStr;
use tap::Pipe;

use crate::{
    Error, Handle, Message, ProcFuture, ProcName, StaticStorage, ToProcName,
    actors::registry,
    error::{NoProc, RuntimeStopped},
    mailbox::{Receiver, TryRecvError},
    pid::Pid,
    protocol,
    runtime::{Rt, RtHandle},
};

/// Execution context of a process.
///
/// Provides access to runtime functionality and particular methods which must run from
/// within a process context. Notably: receiving messages requires a mailbox to be available
/// and therefore must run within a process.
pub struct ProcContext {
    pub(crate) handle: RtHandle,
    pub(crate) this_pid: Pid,
    pub(crate) mbox_rx: Receiver,
}

impl ProcContext {
    /// Generate a new [`Handle`], which is completely unique compared to any [`Handle`] generated
    /// before.
    pub fn new_handle(&self) -> Result<Handle, RuntimeStopped> {
        Ok(self.rt()?.new_handle())
    }

    /// Spawn a new process.
    pub fn spawn<Fut>(
        &self,
        proc: impl FnOnce(ProcContext) -> Fut + 'static,
    ) -> Result<Pid, RuntimeStopped>
    where
        Fut: Future<Output = Result<(), Error>> + Send + 'static,
    {
        self.rt()?.spawn(proc).pipe(Ok)
    }

    /// Spawn a new process which is linked to this one.
    ///
    /// The spawned process is linked before it starts executing, meaning that any process
    /// failure will be delivered.
    pub fn spawn_link<Fut>(
        &self,
        proc: impl FnOnce(ProcContext) -> Fut + 'static,
    ) -> Result<Pid, RuntimeStopped>
    where
        Fut: Future<Output = Result<(), Error>> + Send + 'static,
    {
        let mut proc = Some(proc);

        self.rt()?
            .spawn_dyn(
                &mut move |ctx| {
                    let proc_fut = proc.take().unwrap()(ctx);
                    StaticStorage::Box(Box::new(proc_fut) as Box<ProcFuture>)
                },
                [self.this_pid],
                [],
            )
            .pipe(Ok)
    }

    /// Spawn a new process which is monitored by this one.
    ///
    /// The spawned process is monitored before it starts executing, meaning that any
    /// process failure will be delivered.
    pub fn spawn_monitor<Fut>(
        &self,
        proc: impl FnOnce(ProcContext) -> Fut + 'static,
    ) -> Result<Pid, RuntimeStopped>
    where
        Fut: Future<Output = Result<(), Error>> + Send + 'static,
    {
        self.rt()?
            .spawn_dyn(
                &mut ts_util::fn_::fn_mut1(move |ctx| {
                    StaticStorage::Box(Box::new(proc(ctx)) as Box<ProcFuture>)
                }),
                [],
                [self.this_pid],
            )
            .pipe(Ok)
    }

    /// Get this process's pid.
    pub const fn pid(&self) -> Pid {
        self.this_pid
    }

    /// Resolve the given `proc_name` to a [`Pid`].
    ///
    /// Returns [`Error::NoProc`] if the process is not running.
    ///
    /// This function recurses to look up [`ProcName::Via`].
    pub async fn whereis(&self, proc_name: &dyn ToProcName) -> Result<Pid, Error> {
        let rt = self.rt()?;

        let (reg, name) = match proc_name.to_proc_name() {
            ProcName::Pid(pid) => {
                rt.check_proc(pid)?;
                return Ok(pid);
            }
            ProcName::Global(s) => (rt.global_registry(), s),
            ProcName::Via { registry, name } => {
                let resolver = Box::pin(self.whereis(&registry.as_ref())).await?;

                (resolver, name)
            }
        };

        let rf = rt.new_handle();
        rt.send(
            reg,
            Message::new(protocol::registry::Lookup {
                reply: self.pid(),
                rf,
                name: name.clone(),
            }),
        )?;

        let resp = self
            .recv_where_downcast::<protocol::registry::Reply>(|reply| reply.rf == rf)
            .await?;

        let pid = resp.pid.ok_or(Error::NoProc)?;

        rt.check_proc(pid)?;

        Ok(pid)
    }

    /// Link this process to the specified one.
    ///
    /// If either process dies, it kills the other one, unless it is
    /// [trapping exit messages][ProcContext::trap_exit], in which case a
    /// [`SystemMessage::LinkExit`][crate::SystemMessage::LinkExit] is delivered.
    pub async fn link(&self, name: &dyn ToProcName) -> Result<(), Error> {
        let pid = self.whereis(name).await?;

        self.rt()?.link(self.this_pid, pid)
    }

    /// Unlink this process from the specified one.
    pub async fn unlink(&self, name: &dyn ToProcName) -> Result<(), Error> {
        let pid = self.whereis(name).await?;

        self.rt()?.unlink(self.this_pid, pid)
    }

    /// Monitor the specified process.
    ///
    /// This causes the runtime to send [`SystemMessage::Down`][crate::SystemMessage::Down]
    /// messages when monitored processes die.
    pub async fn monitor(&self, name: &dyn ToProcName) -> Result<Handle, Error> {
        let pid = self.whereis(name).await?;

        self.rt()?.monitor(self.pid(), pid)
    }

    /// Unmonitor the specified process.
    ///
    /// Inverse of [`ProcContext::monitor`].
    pub fn unmonitor(&self, monitor: Handle) -> Result<(), Error> {
        self.rt()?.unmonitor(self.pid(), monitor)
    }

    /// Configure this process to trap exits from linked processes.
    ///
    /// This causes the runtime to send a
    /// [`SystemMessage::LinkExit`][crate::SystemMessage::LinkExit] message to this
    /// process when its links die rather than killing it (which is the default behavior).
    pub fn trap_exit(&self, mut trap: bool) -> Result<bool, RuntimeStopped> {
        // Unwrap: this-pid is known to be alive because the context is.
        self.rt()?
            .with_proc_mut_dyn(self.this_pid, &mut |p| {
                core::mem::swap(&mut trap, &mut p.trap_exit);
            })
            .unwrap();

        Ok(trap)
    }

    /// Receive a message from our mailbox.
    ///
    /// Returns [`NoProc`] if this process has been dropped by the runtime (this is
    /// unrecoverable).
    pub async fn recv(&self) -> Result<Message, NoProc> {
        self.mbox_rx.recv().await.ok_or(NoProc)
    }

    /// Try to receive a message from our mailbox.
    ///
    /// If no message is available, returns `Ok(None)`.
    ///
    /// Returns [`NoProc`] if this process has been dropped by the runtime (this is
    /// unrecoverable).
    pub fn try_recv(&self) -> Result<Option<Message>, NoProc> {
        match self.mbox_rx.try_recv() {
            Ok(msg) => Ok(Some(msg)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Closed) => Err(NoProc),
        }
    }

    /// Receive the first message matching the predicate, waiting until such a message
    /// becomes available.
    ///
    /// Returns [`NoProc`] if this process has been dropped by the runtime (this is
    /// unrecoverable).
    ///
    /// # Usage model
    ///
    /// This function does _not_ remove messages not matching the predicate from
    /// the process mailbox, meaning that if `recv` is never called, the process's mailbox
    /// may fill up and have no way to empty:
    ///
    /// ```no_run
    /// # use ts_actor::runtime::{Tokio, self};
    /// # let rt = runtime::new(Tokio::current());
    /// # struct MyMsg1;
    /// # struct MyMsg2;
    /// # rt.run(async |ctx| {
    /// // This is prone to locking up if messages aren't received
    /// // exactly as you expect:
    /// loop {
    ///     ctx.recv_where(|msg| msg.is::<MyMsg1>()).await?;
    ///     ctx.recv_where(|msg| msg.is::<MyMsg2>()).await?;
    /// }
    ///
    /// // Prefer to use msg_match! with recv() for a general receive loop:
    /// loop {
    ///     ts_actor::msg_match! {
    ///         ctx.recv().await?,
    ///         MyMsg1: _ => { /* do something */ },
    ///         MyMsg2: _ => { /* do something else */ },
    ///         else _msg => { /* unknown message */ },
    ///     };
    /// }
    /// # Ok(())
    /// # });
    /// ```
    ///
    /// This function will instead generally be used to model RPC patterns where
    /// this process expects specific message(s) in response to message(s) it sent:
    ///
    /// ```no_run
    /// # use ts_actor::runtime::{Tokio, self};
    /// # use ts_actor::Message;
    /// # let rt = runtime::new(Tokio::current());
    /// # struct MyRequest(ts_actor::Handle);
    /// # struct MyResponse(ts_actor::Handle);
    /// # rt.run(async |ctx| {
    /// let rf = ctx.new_handle()?;
    ///
    /// ctx.send(&"target_pid", Message::new(MyRequest(rf))).await?;
    /// let rep = ctx.recv_where(|msg| {
    ///     if let Some(msg) = msg.downcast_ref::<MyResponse>() && msg.0 == rf {
    ///         true
    ///     } else {
    ///         false
    ///     }
    /// }).await?;
    /// # Ok(())
    /// # });
    /// ```
    pub async fn recv_where(&self, pred: impl Fn(&Message) -> bool) -> Result<Message, NoProc> {
        self.mbox_rx.recv_where(pred).await.ok_or(NoProc)
    }

    /// Receive the next message which is a `T` and attempt to downcast it.
    ///
    /// This is a helper mostly useful for writing tests or very well-defined message
    /// exchanges.
    ///
    /// Returns [`NoProc`] if this process has been dropped by the runtime (this is
    /// unrecoverable).
    pub async fn recv_downcast<T>(&self) -> Result<T, NoProc>
    where
        T: 'static,
    {
        self.recv_where_downcast::<T>(|_| true).await
    }

    /// Helper wrapping [`ProcContext::recv_where`] which downcasts the message type to `T`.
    ///
    /// Returns [`NoProc`] if this process has been dropped by the runtime (this is
    /// unrecoverable).
    pub async fn recv_where_downcast<T>(&self, pred: impl Fn(&T) -> bool) -> Result<T, NoProc>
    where
        T: Any,
    {
        let t = self
            .recv_where(|x| {
                let Some(x) = x.downcast_ref::<T>() else {
                    return false;
                };

                pred(x)
            })
            .await?;

        // Predicate only succeeded if the message was a `T`.
        Ok(t.downcast().unwrap())
    }

    /// Receive the first message matching the predicate, returning `None` if no such
    /// message is in this process's mailbox.
    ///
    /// Returns [`NoProc`] if this process has been dropped by the runtime (this is
    /// unrecoverable).
    pub fn try_recv_where(
        &self,
        pred: impl Fn(&Message) -> bool,
    ) -> Result<Option<Message>, NoProc> {
        match self.mbox_rx.try_recv_where(pred) {
            Ok(msg) => Ok(Some(msg)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Closed) => Err(NoProc),
        }
    }

    /// Helper wrapping [`ProcContext::try_recv_where`] which downcasts the message type to `T`.
    ///
    /// Returns [`NoProc`] if this process has been dropped by the runtime (this is
    /// unrecoverable).
    pub fn try_recv_where_downcast<T>(&self, pred: impl Fn(&T) -> bool) -> Result<Option<T>, NoProc>
    where
        T: Any,
    {
        let t = self.try_recv_where(|x| {
            let Some(x) = x.downcast_ref::<T>() else {
                return false;
            };

            pred(x)
        })?;

        // Predicate only succeeded if the message was a `T`.
        Ok(t.map(|x| x.downcast().unwrap()))
    }

    /// Send `message` to the process specified by `pid`.
    ///
    /// May error with either [`Error::NoProc`] or [`Error::RuntimeStopped`].
    pub async fn send(&self, name: &dyn ToProcName, message: Message) -> Result<(), Error> {
        let pid = self.whereis(name).await?;
        self.rt()?.send(pid, message)?;

        Ok(())
    }

    /// Register this process as `name` with the global registry.
    pub async fn register(&self, name: impl Into<SmolStr>) -> Result<(), Error> {
        self.register_other(self.this_pid, name.into()).await
    }

    /// Register another process as `name` with the global registry.
    pub async fn register_other(&self, pid: Pid, name: impl Into<SmolStr>) -> Result<(), Error> {
        registry::register(self, &self.rt()?.global_registry(), pid, name.into()).await?;

        Ok(())
    }

    /// Wait for the given process name to be registered in the global registry.
    pub async fn wait_proc(&self, name: impl Into<SmolStr>) -> Result<Pid, Error> {
        registry::wait_for(self, &self.rt()?.global_registry(), name.into()).await
    }

    /// Check whether the proc identified by `pid` is alive.
    pub fn check_proc(&self, pid: Pid) -> Result<(), Error> {
        self.rt()?.check_proc(pid)?;
        Ok(())
    }

    /// Report the [`Pid`] of the global registry.
    pub fn global_registry(&self) -> Result<Pid, RuntimeStopped> {
        Ok(self.rt()?.global_registry())
    }

    /// Sleep for the given [`Duration`][core::time::Duration].
    ///
    /// This uses the executor's sleep implementation.
    pub async fn sleep(&self, duration: core::time::Duration) -> Result<(), RuntimeStopped> {
        self.rt()?.executor().sleep(duration).await;
        Ok(())
    }

    /// Kill the given process.
    ///
    /// May return [`NoProc`] or [`RuntimeStopped`].
    pub async fn kill(&self, proc: &dyn ToProcName) -> Result<(), Error> {
        let pid = self.whereis(proc).await?;
        self.rt()?.kill(pid)?;
        Ok(())
    }

    pub(crate) fn rt(&self) -> Result<Arc<dyn Rt>, RuntimeStopped> {
        self.handle.runtime()
    }
}
