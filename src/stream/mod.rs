use aggligator::io::{DynSink, DynStream};
use std::pin::Pin;

type PathTx = Pin<Box<dyn DynSink>>;
type PathRx = Pin<Box<dyn DynStream>>;

pub mod metered_stream;
pub mod multipath_listener;
pub mod multipath_client;

#[cfg(test)]
mod multipath_tests;
