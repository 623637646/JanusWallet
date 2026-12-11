//! [`Published`]: state that only `&mut self` can change, followed by subscribers.

use rx_rust::{
    observer::Observer,
    subject::{SubjectExt, SubjectObservable, behavior_subject::BehaviorSubject},
    thread_mode::Shared,
};
use std::convert::Infallible;

/// What [`Published::observable`] returns: the subject's observable side, which replays the
/// current value and follows every change, but cannot push one.
pub type PublishedObservable<T> =
    SubjectObservable<BehaviorSubject<'static, T, Infallible, Shared>>;

/// A value its owner changes and every subscriber follows.
///
/// rx-rust subjects are shared: a clone pushes into the same subject, and cloning needs only
/// `&self`. A subject kept as a plain field would therefore let any `&self` method change the
/// state behind the back of `&mut self`. Here the subject is private and never handed out:
/// [`set`](Self::set), on `&mut self`, is the only way to change the value, and subscribers get
/// only its observable side.
pub(crate) struct Published<T> {
    subject: BehaviorSubject<'static, T, Infallible, Shared>,
}

impl<T> Published<T>
where
    T: Clone + Send + Sync + 'static,
{
    pub(crate) fn new(value: T) -> Self {
        Self {
            subject: BehaviorSubject::shared(value),
        }
    }

    /// Replaces the value and pushes it to every subscriber.
    pub(crate) fn set(&mut self, value: T) {
        let _ = self.subject.on_next(value);
    }

    /// The current value, cloned.
    pub(crate) fn value(&self) -> T {
        self.subject.value()
    }

    /// Replays the current value, then follows every change.
    pub(crate) fn observable(&self) -> PublishedObservable<T> {
        self.subject.clone().into_observable()
    }
}
