// Copyright © 2024-26 The Johns Hopkins Applied Physics Laboratory LLC.
//
// This program is free software: you can redistribute it and/or
// modify it under the terms of the GNU Affero General Public License,
// version 3, as published by the Free Software Foundation.  If you
// would like to purchase a commercial license for this software, please
// contact APL’s Tech Transfer at 240-592-0817 or
// techtransfer@jhuapl.edu.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public
// License along with this program.  If not, see
// <https://www.gnu.org/licenses/>.

//! Configuration objects.
//!
//! This module provides configuration objects for creating various
//! types in this crate.  Configuration objects support
//! serialization/deserialization through [`serde`], and are designed
//! specifically to be serialized and deserialized as YAML using
//! `yaml_serde`.

use std::time::Duration;

use constellation_common::retry::Retry;
use constellation_consensus_common::config::SingleRoundConfig;
use serde::Deserialize;
use serde::Serialize;

/// Configuration for a PBFT protocol instance.
///
/// # YAML Format
///
/// The YAML format is the same as for [`SingleRoundConfig`], with
/// [`PBFTProtoStateConfig`] as the state type.
#[derive(
    Clone, Debug, Default, Deserialize, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename = "pbft-config")]
#[serde(rename_all = "kebab-case")]
#[serde(default)]
pub struct PBFTConfig<PartyCodec>
where
    PartyCodec: Default {
    #[serde(flatten)]
    state: SingleRoundConfig<PartyCodec, PBFTProtoStateConfig>
}

/// Configuration for individual rounds for the PBFT consensus protocol.
///
/// # YAML Format
///
/// The YAML format has the following fields, all of which are optional:
///
/// - `view-change-rounds`: Number of rounds after which to initiate a
///   view-change.
///
/// - `view-change-failures`: Total number of failed rounds after
///   which to initiate a view change.
///
/// - `view-change-consecutive-failures`: Number of consecutive failed
///   rounds after which to initiate a view-change.
///
/// - `view-change-time`: Amount of real time after which to initiate
///   a view-change.
///
/// - `view-change-stall-time`: Maximum amount of real time without a
///   successful round after which to initiate a view-change.
///
/// Additionally, this structure incorporates the fields of a
/// [`PBFTOutboundConfig`].
#[derive(Clone, Debug, Deserialize, PartialEq, PartialOrd, Serialize)]
#[serde(rename = "pbft-state-config")]
#[serde(rename_all = "kebab-case")]
#[serde(default)]
pub struct PBFTProtoStateConfig {
    /// Number of rounds before we start proposing view changes.
    #[serde(default = "PBFTProtoStateConfig::default_view_change_rounds")]
    view_change_rounds: usize,
    /// Number of failed rounds before we start proposing view
    /// changes.
    #[serde(default = "PBFTProtoStateConfig::default_view_change_failures")]
    view_change_failures: usize,
    /// Number of consecutive failed rounds before we start proposing
    /// view changes.
    #[serde(
        default = "PBFTProtoStateConfig::default_view_change_consecutive_failures"
    )]
    view_change_consecutive_failures: usize,
    /// Wall-clock time before we start proposing view changes.
    #[serde(default = "PBFTProtoStateConfig::default_view_change_time")]
    view_change_time: Option<Duration>,
    /// Wall-clock time without a successful round before we start
    /// proposing view changes.
    ///
    /// This will not trigger if there are no pending transactions.
    #[serde(default = "PBFTProtoStateConfig::default_view_change_stall_time")]
    view_change_stall_time: Option<Duration>,
    /// Outbound mailbox configuration.
    #[serde(default)]
    #[serde(flatten)]
    outbound: PBFTOutboundConfig
}

impl Default for PBFTProtoStateConfig {
    #[inline]
    fn default() -> Self {
        PBFTProtoStateConfig {
            view_change_rounds:
                PBFTProtoStateConfig::default_view_change_rounds(),
            view_change_failures:
                PBFTProtoStateConfig::default_view_change_failures(),
            view_change_consecutive_failures:
                PBFTProtoStateConfig::default_view_change_consecutive_failures(),
            view_change_time: PBFTProtoStateConfig::default_view_change_time(),
            view_change_stall_time:
                PBFTProtoStateConfig::default_view_change_stall_time(),
            outbound: PBFTOutboundConfig::default()
        }
    }
}

/// Configuration for the PBFT outbound message mailbox.
///
/// # YAML Format
///
/// - `retry`: [`Retry`] configuration for sending messages.
#[derive(Clone, Debug, Deserialize, PartialEq, PartialOrd, Serialize)]
#[serde(rename = "pbft-config")]
#[serde(rename_all = "kebab-case")]
#[serde(default)]
pub struct PBFTOutboundConfig {
    #[serde(default = "PBFTOutboundConfig::default_retry")]
    retry: Retry
}

impl Default for PBFTOutboundConfig {
    #[inline]
    fn default() -> Self {
        PBFTOutboundConfig {
            retry: PBFTOutboundConfig::default_retry()
        }
    }
}

impl PBFTProtoStateConfig {
    /// Create a `PBFTProtoStateConfig` from its components.
    ///
    /// # Parameters
    ///
    /// - `outbound`: The outbound mailbox configuration.
    ///
    /// - `view_change_rounds`: The number of rounds after which to
    ///   initiate a view-change.
    ///
    /// - `view_change_failures`: The total number of failed rounds
    ///   after which to initiate a view change.
    ///
    /// - `view_change_consecutive_failures`: The number of
    ///   consecutive failed rounds after which to initiate a
    ///   view-change.
    ///
    /// - `view_change_time`: The amount of real time after which to
    ///   initiate a view-change.
    ///
    /// - `view_change_stall_time`: The maximum amount of real time
    ///   without a successful round after which to initiate a
    ///   view-change.
    #[inline]
    pub fn create(
        outbound: PBFTOutboundConfig,
        view_change_rounds: usize,
        view_change_failures: usize,
        view_change_consecutive_failures: usize,
        view_change_time: Option<Duration>,
        view_change_stall_time: Option<Duration>
    ) -> Self {
        PBFTProtoStateConfig {
            view_change_rounds: view_change_rounds,
            view_change_failures: view_change_failures,
            view_change_consecutive_failures: view_change_consecutive_failures,
            view_change_time: view_change_time,
            view_change_stall_time: view_change_stall_time,
            outbound: outbound
        }
    }

    /// Get the outbound mailbox configuration.
    #[inline]
    pub fn outbound(&self) -> &PBFTOutboundConfig {
        &self.outbound
    }

    /// Get the number of rounds after which to initiate a
    /// view-change.
    #[inline]
    pub fn view_change_rounds(&self) -> usize {
        self.view_change_rounds
    }

    /// Get the total number of failed rounds after which to initiate
    /// a view change.
    #[inline]
    pub fn view_change_failures(&self) -> usize {
        self.view_change_failures
    }

    /// Get the number of consecutive failed rounds after which to
    /// initiate a view-change.
    #[inline]
    pub fn view_change_consecutive_failures(&self) -> usize {
        self.view_change_consecutive_failures
    }

    /// Get the amount of real time after which to initiate a
    /// view-change.
    #[inline]
    pub fn view_change_time(&self) -> Option<Duration> {
        self.view_change_time
    }

    /// Get the maximum amount of real time without a successful round
    /// after which to initiate a view-change.
    #[inline]
    pub fn view_change_stall_time(&self) -> Option<Duration> {
        self.view_change_stall_time
    }

    /// Decompose a `PBFTProtoStateConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. The outbound mailbox configuration.
    ///
    /// 1. The number of rounds after which to initiate a view-change.
    ///
    /// 1. The total number of failed rounds after which to initiate a
    ///    view change.
    ///
    /// 1. The number of consecutive failed rounds after which to
    ///    initiate a view-change.
    ///
    /// 1. The amount of real time after which to initiate a
    ///    view-change.
    ///
    /// 1. The maximum amount of real time without a successful round
    ///    after which to initiate a view-change.
    #[inline]
    pub fn take(
        self
    ) -> (
        PBFTOutboundConfig,
        usize,
        usize,
        usize,
        Option<Duration>,
        Option<Duration>
    ) {
        (
            self.outbound,
            self.view_change_rounds,
            self.view_change_failures,
            self.view_change_consecutive_failures,
            self.view_change_time,
            self.view_change_stall_time
        )
    }

    #[inline]
    fn default_view_change_rounds() -> usize {
        256
    }

    #[inline]
    fn default_view_change_failures() -> usize {
        64
    }

    #[inline]
    fn default_view_change_consecutive_failures() -> usize {
        8
    }

    #[inline]
    pub fn default_view_change_time() -> Option<Duration> {
        Some(Duration::from_secs(30))
    }

    #[inline]
    pub fn default_view_change_stall_time() -> Option<Duration> {
        Some(Duration::from_secs(10))
    }
}

impl<PartyCodec> PBFTConfig<PartyCodec>
where
    PartyCodec: Default
{
    /// Create a `PBFTConfig from its components.
    ///
    /// # Parameters
    ///
    /// - `state`: The
    ///   [`SingleRound`](constellation_consensus_common::round::SingleRound)
    ///   configuration.
    #[inline]
    pub fn create(
        state: SingleRoundConfig<PartyCodec, PBFTProtoStateConfig>
    ) -> Self {
        PBFTConfig { state: state }
    }

    /// Get the
    /// [`SingleRound`](constellation_consensus_common::round::SingleRound)
    /// configuration.
    #[inline]
    pub fn state(
        &self
    ) -> &SingleRoundConfig<PartyCodec, PBFTProtoStateConfig> {
        &self.state
    }

    /// Decompose this `PBFTConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a [`SingleRoundConfig`].
    #[inline]
    pub fn take(self) -> SingleRoundConfig<PartyCodec, PBFTProtoStateConfig> {
        self.state
    }
}

impl PBFTOutboundConfig {
    /// Create a `PBFTOutboundConfig` from its components.
    ///
    /// # Parameters
    ///
    /// - `retry`: The retry configuration for outbound messages.
    #[inline]
    pub fn create(retry: Retry) -> Self {
        PBFTOutboundConfig { retry: retry }
    }

    /// The retry configuration for outbound messages.
    #[inline]
    pub fn retry(&self) -> &Retry {
        &self.retry
    }

    /// Decompose this `PBFTOutboundConfig` into its components
    ///
    /// # Return Value
    ///
    /// Returns the retry configuration for outbound messages.
    #[inline]
    pub fn take(self) -> Retry {
        self.retry
    }

    fn default_retry() -> Retry {
        Retry::TERRESTRIAL_NETWORK_DEFAULT
    }
}
