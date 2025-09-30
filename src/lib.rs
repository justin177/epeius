use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct TrojanHeader {
    has_error: bool,
    message: String,
    address_remote: String,
    port_remote: u16,
    raw_client_data: Vec<u8>,
}

#[wasm_bindgen]
impl TrojanHeader {
    #[wasm_bindgen(getter)]
    pub fn has_error(&self) -> bool {
        self.has_error
    }

    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn address_remote(&self) -> String {
        self.address_remote.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn port_remote(&self) -> u16 {
        self.port_remote
    }

    #[wasm_bindgen(getter)]
    pub fn raw_client_data(&self) -> Vec<u8> {
        self.raw_client_data.clone()
    }
}

fn is_valid_sha224(password: &str) -> bool {
    let sha224_regex = regex::Regex::new(r"^[0-9a-f]{56}$").unwrap();
    sha224_regex.is_match(password)
}

#[wasm_bindgen]
pub fn parse_trojan_header(buffer: &[u8], sha224_password: &str) -> TrojanHeader {
    if buffer.len() < 56 {
        return TrojanHeader {
            has_error: true,
            message: "invalid data".to_string(),
            address_remote: String::new(),
            port_remote: 0,
            raw_client_data: Vec::new(),
        };
    }

    if !is_valid_sha224(sha224_password) {
        return TrojanHeader {
            has_error: true,
            message: "invalid SHA224 password".to_string(),
            address_remote: String::new(),
            port_remote: 0,
            raw_client_data: Vec::new(),
        };
    }

    let cr_lf_index = 56;
    if buffer.len() < cr_lf_index + 2 || buffer[cr_lf_index] != 0x0d || buffer[cr_lf_index + 1] != 0x0a {
        return TrojanHeader {
            has_error: true,
            message: "invalid header format (missing CR LF)".to_string(),
            address_remote: String::new(),
            port_remote: 0,
            raw_client_data: Vec::new(),
        };
    }

    let password_bytes = &buffer[0..cr_lf_index];
    let password = String::from_utf8_lossy(password_bytes);
    
    if password != sha224_password {
        return TrojanHeader {
            has_error: true,
            message: "invalid password".to_string(),
            address_remote: String::new(),
            port_remote: 0,
            raw_client_data: Vec::new(),
        };
    }

    let socks5_data_buffer = &buffer[cr_lf_index + 2..];
    if socks5_data_buffer.len() < 6 {
        return TrojanHeader {
            has_error: true,
            message: "invalid SOCKS5 request data".to_string(),
            address_remote: String::new(),
            port_remote: 0,
            raw_client_data: Vec::new(),
        };
    }

    let cmd = socks5_data_buffer[0];
    if cmd != 1 {
        return TrojanHeader {
            has_error: true,
            message: "unsupported command, only TCP (CONNECT) is allowed".to_string(),
            address_remote: String::new(),
            port_remote: 0,
            raw_client_data: Vec::new(),
        };
    }

    let atype = socks5_data_buffer[1];
    let address_length;
    let mut address_index = 2;
    let address;

    match atype {
        1 => {
            address_length = 4;
            if socks5_data_buffer.len() < address_index + address_length {
                return TrojanHeader {
                    has_error: true,
                    message: "invalid IPv4 address length".to_string(),
                    address_remote: String::new(),
                    port_remote: 0,
                    raw_client_data: Vec::new(),
                };
            }
            let ip_parts: Vec<String> = socks5_data_buffer[address_index..address_index + address_length]
                .iter()
                .map(|&b| b.to_string())
                .collect();
            address = ip_parts.join(".");
        }
        3 => {
            if socks5_data_buffer.len() < address_index + 1 {
                return TrojanHeader {
                    has_error: true,
                    message: "invalid domain name length".to_string(),
                    address_remote: String::new(),
                    port_remote: 0,
                    raw_client_data: Vec::new(),
                };
            }
            address_length = socks5_data_buffer[address_index] as usize;
            address_index += 1;
            
            if socks5_data_buffer.len() < address_index + address_length {
                return TrojanHeader {
                    has_error: true,
                    message: "invalid domain name data".to_string(),
                    address_remote: String::new(),
                    port_remote: 0,
                    raw_client_data: Vec::new(),
                };
            }
            
            address = String::from_utf8_lossy(&socks5_data_buffer[address_index..address_index + address_length])
                .to_string();
        }
        4 => {
            address_length = 16;
            if socks5_data_buffer.len() < address_index + address_length {
                return TrojanHeader {
                    has_error: true,
                    message: "invalid IPv6 address length".to_string(),
                    address_remote: String::new(),
                    port_remote: 0,
                    raw_client_data: Vec::new(),
                };
            }
            
            let mut ipv6_parts = Vec::new();
            for i in 0..8 {
                let start = address_index + (i * 2);
                let part = u16::from_be_bytes([socks5_data_buffer[start], socks5_data_buffer[start + 1]]);
                ipv6_parts.push(format!("{:x}", part));
            }
            address = ipv6_parts.join(":");
        }
        _ => {
            return TrojanHeader {
                has_error: true,
                message: format!("invalid addressType is {}", atype),
                address_remote: String::new(),
                port_remote: 0,
                raw_client_data: Vec::new(),
            };
        }
    }

    if address.is_empty() {
        return TrojanHeader {
            has_error: true,
            message: format!("address is empty, addressType is {}", atype),
            address_remote: String::new(),
            port_remote: 0,
            raw_client_data: Vec::new(),
        };
    }

    let port_index = address_index + address_length;
    if socks5_data_buffer.len() < port_index + 2 {
        return TrojanHeader {
            has_error: true,
            message: "invalid port data".to_string(),
            address_remote: String::new(),
            port_remote: 0,
            raw_client_data: Vec::new(),
        };
    }

    let port_remote = u16::from_be_bytes([socks5_data_buffer[port_index], socks5_data_buffer[port_index + 1]]);
    
    let raw_client_data = if socks5_data_buffer.len() > port_index + 4 {
        socks5_data_buffer[port_index + 4..].to_vec()
    } else {
        Vec::new()
    };

    TrojanHeader {
        has_error: false,
        message: String::new(),
        address_remote: address,
        port_remote,
        raw_client_data,
    }
}