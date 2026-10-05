//! Stable outbound identities shared by routing, TCP and UDP dispatch.
//!
//! Removing a handler only removes its registration. Existing connections and
//! packet associations retain the compiled handler, as Go's manager does.
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use super::mux_runtime::MuxOutbound;
use crate::{config::Outbound, router::OutboundRegistry, transport::OutboundTransport};

/// Carrier tasks outlive their pool registration. Retain the dial identity (or
/// Hysteria manager) for the lifetime of the actual stream, without a pool cycle.
pub(super) fn retain_stream<T: Send + Sync + 'static>(
    stream: crate::transport::BoxStream,
    owner: Arc<T>,
) -> crate::transport::BoxStream {
    Box::new(RetainedStream {
        stream,
        _owner: owner,
    })
}

struct RetainedStream<T> {
    stream: crate::transport::BoxStream,
    _owner: Arc<T>,
}
impl<T> tokio::io::AsyncRead for RetainedStream<T> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_read(cx, buffer)
    }
}
impl<T> tokio::io::AsyncWrite for RetainedStream<T> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_write(cx, buffer)
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, buffer)
    }
}

/// Immutable dial identity retained by admitted sessions and lazy pool redials.
/// It never owns mux pools, so handler -> pool -> spec cannot form a cycle.
pub(super) struct OutboundDialSpec {
    pub(super) tag: String,
    pub(super) protocol: Option<Outbound>,
    pub(super) transport: OutboundTransport,
    pub(super) wire_sender_settings_absent: bool,
    pub(super) wireguard: super::wireguard_runtime::EngineOwner,
    pub(super) masque: tokio::sync::Mutex<Option<Arc<crate::transport::masque::MasqueClient>>>,
    pub(super) hysteria: Option<Arc<crate::protocol::hysteria_runtime::HysteriaOutbound>>,
}

impl OutboundDialSpec {
    pub(super) fn new(
        tag: String,
        protocol: Option<Outbound>,
        transport: OutboundTransport,
        wire_sender_settings_absent: bool,
    ) -> Arc<Self> {
        let hysteria = match &protocol {
            Some(Outbound::Hysteria { dialer }) => Some(Arc::new(
                crate::protocol::hysteria_runtime::HysteriaOutbound::new(dialer.as_ref().clone()),
            )),
            _ => None,
        };
        Arc::new(Self {
            tag,
            protocol,
            transport,
            wire_sender_settings_absent,
            wireguard: Default::default(),
            masque: Default::default(),
            hysteria,
        })
    }
}

pub(super) struct CompiledOutbound {
    pub(super) spec: Arc<OutboundDialSpec>,
    pub(super) mux: Option<MuxOutbound>,
}

impl std::ops::Deref for CompiledOutbound {
    type Target = OutboundDialSpec;
    fn deref(&self) -> &Self::Target {
        &self.spec
    }
}

#[derive(Default)]
struct State {
    slots: Vec<Option<Arc<CompiledOutbound>>>,
    tags: HashMap<String, usize>,
    default: Option<usize>,
}

#[derive(Default)]
pub(super) struct OutboundSet(RwLock<State>);

impl OutboundSet {
    pub(super) fn insert(&self, entry: CompiledOutbound) -> Result<usize, String> {
        self.insert_with(entry, |_| {})
    }

    pub(super) fn insert_with(
        &self,
        entry: CompiledOutbound,
        publish: impl FnOnce(usize),
    ) -> Result<usize, String> {
        let mut state = self.0.write().unwrap_or_else(|p| p.into_inner());
        let duplicate = !entry.tag.is_empty() && state.tags.contains_key(&entry.tag);
        if duplicate && state.default.is_some() {
            return Err(format!(
                "app/proxyman/outbound: existing tag found: {}",
                entry.tag
            ));
        }
        let slot = state.slots.len();
        publish(slot);
        if state.default.is_none() {
            state.default = Some(slot);
        }
        // Go assigns the default before checking tag duplication. A failed
        // duplicate addition can therefore restore only the default handler.
        if duplicate {
            let error = format!("app/proxyman/outbound: existing tag found: {}", entry.tag);
            state.slots.push(Some(Arc::new(entry)));
            return Err(error);
        }
        if !entry.tag.is_empty() {
            state.tags.insert(entry.tag.clone(), slot);
        }
        state.slots.push(Some(Arc::new(entry)));
        Ok(slot)
    }

    pub(super) fn snapshot(&self, slot: usize) -> Option<Arc<CompiledOutbound>> {
        self.0
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .slots
            .get(slot)
            .and_then(Clone::clone)
    }

    pub(super) fn remove(&self, tag: &str) -> Vec<usize> {
        let mut state = self.0.write().unwrap_or_else(|p| p.into_inner());
        let mut retired = Vec::new();
        if let Some(slot) = state.tags.remove(tag) {
            retired.push(slot);
        }
        if let Some(slot) = state.default
            && state.slots[slot]
                .as_ref()
                .is_some_and(|entry| entry.tag == tag)
        {
            state.default = None;
            if !retired.contains(&slot) {
                retired.push(slot);
            }
        }
        for slot in &retired {
            state.slots[*slot] = None;
        }
        retired
    }
}

impl OutboundRegistry for OutboundSet {
    fn lookup(&self, tag: &str) -> Option<usize> {
        self.0
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .tags
            .get(tag)
            .copied()
    }
    fn candidates(&self) -> Vec<String> {
        self.0
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .tags
            .keys()
            .cloned()
            .collect()
    }
    fn default_outbound(&self) -> Option<usize> {
        self.0.read().unwrap_or_else(|p| p.into_inner()).default
    }
}
