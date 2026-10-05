//! DNS application transport bridge, installed after runtime construction.

use crate::{address::Destination, transport::BoxStream};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, OnceLock},
};

pub type NetworkFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// Raw transports through the selected outbound. DNS owns wire framing, TLS
/// identity, response validation, caching, and the query deadline.
pub trait AppNetwork: Send + Sync {
    fn cancellation(&self) -> tokio_util::sync::CancellationToken {
        tokio_util::sync::CancellationToken::new()
    }
    fn connect_tcp<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Destination,
        protocol: &'static str,
    ) -> NetworkFuture<'a, BoxStream>;
    fn exchange_udp<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Destination,
        query: &'a [u8],
    ) -> NetworkFuture<'a, Vec<u8>>;
}

pub(crate) type NetworkSlot = Arc<OnceLock<Arc<dyn AppNetwork>>>;

#[derive(Clone)]
pub(crate) struct NetworkBinding {
    pub slot: NetworkSlot,
    pub tag: String,
    pub local: bool,
}

impl NetworkBinding {
    pub fn network(&self) -> Option<&Arc<dyn AppNetwork>> {
        if self.local { None } else { self.slot.get() }
    }
}
