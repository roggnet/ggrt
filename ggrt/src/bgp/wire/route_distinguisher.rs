// Copyright 2026 ggrt Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::fmt;
use std::net::Ipv4Addr;

/// Route Distinguisher (RFC 4364 Section 4.2), as on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct RouteDistinguisher(pub [u8; 8]);

impl fmt::Display for RouteDistinguisher {
    /// Types 0-2 as `admin:assigned`, others as hex.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [type_high, type_low, value @ ..] = self.0;
        match u16::from_be_bytes([type_high, type_low]) {
            0 => write!(
                f,
                "{}:{}",
                u16::from_be_bytes([value[0], value[1]]),
                u32::from_be_bytes([value[2], value[3], value[4], value[5]])
            ),
            1 => write!(
                f,
                "{}:{}",
                Ipv4Addr::new(value[0], value[1], value[2], value[3]),
                u16::from_be_bytes([value[4], value[5]])
            ),
            2 => write!(
                f,
                "{}:{}",
                u32::from_be_bytes([value[0], value[1], value[2], value[3]]),
                u16::from_be_bytes([value[4], value[5]])
            ),
            _ => {
                write!(f, "0x")?;
                self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rd_display() {
        let cases = [
            ([0, 0, 0xfd, 0xe8, 0, 0, 0, 100], "65000:100"),
            ([0, 1, 192, 0, 2, 1, 0, 7], "192.0.2.1:7"),
            ([0, 2, 0, 1, 0, 0, 0, 5], "65536:5"),
            ([0, 3, 1, 2, 3, 4, 5, 6], "0x0003010203040506"),
        ];
        for (raw, want) in cases {
            assert_eq!(RouteDistinguisher(raw).to_string(), want, "{raw:?}");
        }
    }
}
