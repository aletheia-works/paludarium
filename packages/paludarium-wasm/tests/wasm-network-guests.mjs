// Freestanding x86-64 guests for the network tests, and the bytes they read:
// shared by the Node.js tests and the browser page of wasm-browser-network.mjs.

// socket, connect to the sockaddr_in at 0x402000, send the 6 bytes at
// 0x402010, shutdown(SHUT_WR), copy what comes back to stdout, exit 0; a
// failed call exits with its errno. Built from x86-64 assembly (GNU as).
export const TCP = "b829000000bf02000000be0100000031d20f054885c0787b4989c4b82a0000004c89e7be00204000ba100000000f054885c0785fb8010000004c89e7be10204000ba060000000f054885c07846b8300000004c89e7be010000000f0531c04c89e7be20204000ba400000000f054885c0782174164889c2b801000000bf01000000be202040000f05ebd2b83c00000031ff0f0548f7d889c7b83c0000000f05";
// socket, connect to the sockaddr_in at 0x402000, 100 times send the 1000
// bytes at 0x402010 and sleep 2 ms, reading nothing, exit 0; a failed call
// exits with its errno.
export const SENDER = "b829000000bf02000000be0100000031d20f054885c0786a4989c4b82a0000004c89e7be00204000ba100000000f054885c0784ebb64000000b8010000004c89e7be10204000bae80300000f054885c07830b823000000bf082040004883ec1048c704240000000048c744240880841e004889e731f60f054883c410ffcb75b931c048f7d84889c7b83c0000000f05";
// Takes the steps from 0x402010 on, each a letter and a socket's number (16 bits each) and a value (32 bits), which
// steps() writes: `o` opens a socket and connects it to 0x402000, `r` reads as many bytes and `e` until the end, `s`
// sends as many (up to 64 KiB) and `h` shuts the sending down, `c` closes; `f` exits 200 where more than so many bytes
// wait to be read and 201 where fewer than a quarter do; `m` maps as much memory, writes to each page and unmaps it; `x`
// exits with the value. A failed call exits with its errno. Built from freestanding C.
export const STEPS = "554157415641554154534883ec3841bd00000100be00000100ba0300000041ba22000000b80900000031ff49c7c0ffffffff4531c90f054889c3c60001bd102040004c8d74240c448b7d040fb7450083f86c7f4383f8650f8f9c00000083f8630f84fa00000083f8650f85490200000fb74502488b7cc410ba000001004889de4531d24531c04531c931c00f054885c07fdde9e600000083f8710f8f8d00000083f86d0f84ff00000083f86f0f8506020000bf02000000be01000000b82900000031d24531d24531c04531c90f054889c70fb7450248897cc410be00204000ba10000000b82a0000004531d24531c04531c90f05e98400000083f8660f84fa00000083f8680f85ad0100000fb74502488b7cc410be01000000b83000000031d24531d24531c04531c90f05eb5083f8720f844501000083f8730f85790100000fb74502488b7cc410b8010000004889de4c89fa4531d24531c04531c90f05eb1d0fb74502488b7cc410b80300000031f631d24531d24531c04531c90f054989c44d85e40f894601000049f7dcb83c0000004c89e731f631d24531d24531c04531c90f05e927010000ba0300000041ba22000000b80900000031ff4c89fe49c7c0ffffffff4531c90f054889c74d85ff741131c0c60407014805001000004c39f872f1b80b0000004c89fe31d24531d24531c04531c90f05e9d3000000c744240c000000000fb74502488b7cc410be1b540000b8100000004c89f24531d24531c04531c90f054989c4486344240c4c39f87e1ebfc8000000b83c00000031f631d24531d24531c04531c90f05486344240c41c1ef024939c70f8e23ffffffbfc9000000b83c00000031f631d24531d24531c04531c90f05e905ffffff4d85ff744f0fb74502488b7cc4104d39efba00000100490f4cd74889de4531d24531c04531c931c00f054989c44885c00f8ecffeffff4d29e77419ebc8b83c0000004c89ff31f631d24531d24531c04531c90f054883c508e96ffdffff";
// A UDP socket sends the query at 0x402040 (its length at 0x402038) to the
// sockaddr_in at 0x402000 and writes the answer to stdout.
export const DNS = "b829000000bf02000000be0200000031d20f054885c0786c4989c4b82c0000004c89e7be402040008b1425382040004531d241b80020400041b9100000000f054885c0783fb82d0000004c89e7be00224000ba000200004531d24531c04531c90f054885c0781d4889c2b801000000bf01000000be002240000f05b83c00000031ff0f0548f7d889c7b83c0000000f05";

/** A static x86-64 ELF with `code` at 0x401000 and `data` at 0x402000. */
export function elf(code, data) {
  const image = new Uint8Array(8192 + data.length);
  const view = new DataView(image.buffer);
  image.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  const header = [[16, 2, 2], [18, 62, 2], [20, 1, 4], [24, 0x401000, 8], [32, 64, 8], [52, 64, 2], [54, 56, 2], [56, 2, 2]];
  for (const [at, value, size] of header) write(view, at, value, size);
  for (const [base, flags, offset, address, size] of [[64, 5, 4096, 0x401000, code.length], [120, 6, 8192, 0x402000, data.length]]) {
    for (const [at, value, width] of [[0, 1, 4], [4, flags, 4], [8, offset, 8], [16, address, 8], [24, address, 8], [32, size, 8], [40, size, 8], [48, 4096, 8]]) {
      write(view, base + at, value, width);
    }
  }
  image.set(code, 4096);
  image.set(data, 8192);
  return image;
}
function write(view, at, value, size) {
  if (size === 2) view.setUint16(at, value, true);
  else if (size === 4) view.setUint32(at, value, true);
  else view.setBigUint64(at, BigInt(value), true);
}
export const hex = (text) => Uint8Array.from(text.match(/../g), (byte) => parseInt(byte, 16));
/** 1 KiB of data with a sockaddr_in for 127.0.0.1:`port` at its start. */
export function data(port) {
  const bytes = new Uint8Array(1024);
  bytes.set([2, 0, port >> 8, port & 255, 127, 0, 0, 1]);
  return bytes;
}
/** The STEPS guest for 127.0.0.1:`port`, with its steps as `[letter, socket, value]`. */
export function steps(port, list) {
  const bytes = data(port), view = new DataView(bytes.buffer);
  list.forEach(([letter, socket = 0, value = 0], index) => {
    view.setUint16(16 + 8 * index, letter.charCodeAt(0), true);
    view.setUint16(18 + 8 * index, socket, true);
    view.setUint32(20 + 8 * index, value, true);
  });
  return elf(hex(STEPS), bytes);
}
/** A DNS query for `name`'s A record. */
export function query(name) {
  const bytes = [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
  for (const label of name.split(".")) bytes.push(label.length, ...new TextEncoder().encode(label));
  bytes.push(0, 0, 1, 0, 1);
  return bytes;
}
