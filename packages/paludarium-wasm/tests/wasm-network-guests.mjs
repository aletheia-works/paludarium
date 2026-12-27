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
// steps() writes: `o` opens a socket and connects it to 0x402000, `r` reads as many bytes, `l` as many, 4 KiB each
// 5 ms, and `e` until the end; `p` polls and reads up to 64 KiB without waiting until a poll showed a hang-up and the
// read was short, as an event loop may, and exits 202 where that brought another number of bytes and 203 where there
// was nothing to read; `s` sends as many (up to 64 KiB), `b` as many one by one, `n` as many as go
// without waiting, until none does for 300 ms, `h` shuts the sending down, `c`
// closes; `f` exits 200 where more than so many bytes wait to be read and 201 where fewer than half do; `m` maps as
// much memory, writes to each page and unmaps it; `x` exits with the value. A failed call exits with its errno, but for those
// of `p`. Built from freestanding C.
export const STEPS = "554157415641554154534883ec38be00000100ba0300000041ba22000000b80900000031ff49c7c0ffffffff4531c90f054889c348c7c000f0ffffc684030010000001480500100000483d00f0000072ea41bd10204000bd000001004989e6458b7d04410fb7450083f86c7f4d83f8650f8fb000000083f8620f847501000083f8630f841403000083f8650f852d040000410fb74502488b7cc410ba000001004889de4531d24531c04531c931c00f054885c07fdce99b03000083f86f0f8ff100000083f86d0f846701000083f86e0f84ea02000083f86f0f85e0030000bf02000000be01000000b82900000031d24531d24531c04531c90f054889c7410fb7450248897cc410be00204000ba10000000b82a0000004531d24531c04531c90f05e92f03000083f8660f845801000083f8680f84fc02000083f86c0f857d03000048c7442408404b4c0048c70424000000004d85ff0f84bc030000410fb74502488b7cc410b8001000004939c7ba00100000490f4cd74889de4531d24531c04531c931c00f054989c44885c00f8ec6020000b8230000004c89f731f631d24531d24531c04531c90f054d29e70f84a6020000eba783f8700f844601000083f8720f84ba02000083f8730f85ef020000410fb74502488b7cc410b8010000004889de4c89fa4531d24531c04531c90f05e9610200004d85ff0f8411030000410fb74502488b7cc410ba01000000b8010000004889de4531d24531c04531c90f054885c00f8e2d02000049ffcf0f84dd020000ebcaba0300000041ba22000000b80900000031ff4c89fe49c7c0ffffffff4531c90f054889c74d85ff741131c0c60407014805001000004c39f872f1b80b0000004c89fe31d24531d24531c04531c90f05e987020000c7042400000000410fb74502488b7cc410be1b540000b8100000004c89f24531d24531c04531c90f054989c4486304244c39f87e1dbfc8000000b83c00000031f631d24531d24531c04531c90f054863042441d1ef4939c70f8e73010000bfc9000000b83c00000031f631d24531d24531c04531c90f05e9550100004531e4410fb745028b44c410890424c744240401000000be01000000b8070000004c89f748c7c2ffffffff4531d24531c04531c90f05410fb74502488b7cc410ba0000010041ba40000000b82d0000004889de4531c04531c90f054883f8f50f846f0100004885c0b900000000480f4fc84901cc4885c00f8e70010000483dffff00000f877afffffff6442406100f846fffffffe954010000410fb74502488b7cc410b80300000031f631d24531d24531c04531c90f05e99600000048c744240800a3e11148c704240000000041b7014489fd410fb74502488b7cc410ba0000010041ba40000000b82c0000004889de4531c04531c90f054885c0410f9ec77fcf4989c4b8230000004c89f731f631d24531d24531c04531c90f0540f6c50174af4983fcf5bd000001007529e9da000000410fb74502488b7cc410be01000000b83000000031d24531d24531c04531c90f054989c44d85e40f89ad00000049f7dcb83c0000004c89e731f631d24531d24531c04531c90f05e98e0000004d85ff0f8485000000410fb74502488b7cc4104939efba00000100490f4cd74889de4531d24531c04531c931c00f054989c44885c07ea14d29e77452ebcbb83c0000004c89ff31f631d24531d24531c04531c90f05eb37bfcb000000b83c00000031f631d24531d24531c04531c90f054d39fc7419bfca000000b83c00000031f631d24531d24531c04531c90f054983c508e948fbffff4531e4e939ffffff";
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
