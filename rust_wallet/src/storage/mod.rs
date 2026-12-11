//! The stores [`crate::app::WalletApp`] owns and lends to the managers per call: the SQLite
//! database and the host's secure storage. They hold no wallet state of their own and know
//! nothing of the managers; they only read and write what a manager hands them.

pub(crate) mod db;
pub mod secure_storage;
