// Alternative approach using the web target's init() function
// This follows the pattern described in the article for cleaner initialization

import init, { parse_trojan_header } from './trojan_parser_wasm.js';
import wasm from './trojan_parser_wasm_bg.wasm';

let initialized = false;

// Initialize the WASM module
async function initializeWasm() {
    if (!initialized) {
        await init(wasm);
        initialized = true;
    }
}

// Create parser factory function using the cleaner init() approach
export function createTrojanParser(sha224Password) {
    return {
        async parseHeader(buffer) {
            // Ensure WASM is initialized
            await initializeWasm();
            
            if (!(buffer instanceof ArrayBuffer || buffer instanceof Uint8Array)) {
                throw new Error('Buffer must be ArrayBuffer or Uint8Array');
            }

            const uint8Array = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
            const result = parse_trojan_header(uint8Array, sha224Password);

            if (result.has_error) {
                throw new Error(result.message);
            }

            return {
                addressRemote: result.address_remote,
                portRemote: result.port_remote,
                rawClientData: result.raw_client_data
            };
        }
    };
}

// For testing - manual initialization function
export async function initTrojanParser() {
    await initializeWasm();
    return { parse_trojan_header };
}