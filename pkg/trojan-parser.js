// Import the WASM module and JavaScript bindings
import * as imports from './trojan_parser_wasm_bg.js';
import wasmModule from './trojan_parser_wasm_bg.wasm';

// Create WebAssembly instance manually for Cloudflare Workers compatibility
const instance = new WebAssembly.Instance(wasmModule, {
    './trojan_parser_wasm_bg.js': imports
});

// Set the WASM instance for the bindings
imports.__wbg_set_wasm(instance.exports);

// Export the bound functions
export * from './trojan_parser_wasm_bg.js';

// Create parser factory function
export function createTrojanParser(sha224Password) {
    return {
        async parseHeader(buffer) {
            if (!(buffer instanceof ArrayBuffer || buffer instanceof Uint8Array)) {
                throw new Error('Buffer must be ArrayBuffer or Uint8Array');
            }

            const uint8Array = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
            const result = imports.parse_trojan_header(uint8Array, sha224Password);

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