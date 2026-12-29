// What the coordinator does with a guest's connection to the host, apart from
// the guest: no module state, so that a test can use it on its own sockets.

/**
 * Has the peer get `rest`, and then the end, after the run the connection was of. It is cut off once it took nothing
 * for `ms`, as far as this side sees: what it sends does not count. It has `most` in all, however it goes on. `socket` is a net.Socket, or `relayed`, with the relay's credit as its
 * "progress"; `blocked` says that it waits for its "drain", and `ended` that its end was sent.
 */
export function sendRest(socket, rest, { relayed, blocked, ended, ms, most }) {
  const quit = () => socket.destroy();
  let timer;
  const wait = () => { clearTimeout(timer); timer = setTimeout(quit, ms); };
  const last = setTimeout(quit, most);
  socket.once("close", () => { clearTimeout(timer); clearTimeout(last); });
  if (!relayed) {
    // Looks each `ms` whether some went, so a peer that stops is cut off within twice that. The host tells of a part
    // of a write only in the queue's size, which the socket's own timeout goes by too; but what is received restarts
    // that one. Nothing more is written, so any change tells that some went: to the host's kernel, which makes room in
    // large steps, so that a peer that reads very slowly may show nothing for `ms` and is cut off too. Once all went,
    // the peer has `ms` to read what the kernel still holds and end its side.
    const left = () => `${socket.writableLength} ${socket._handle?.writeQueueSize}`;
    const look = before => { timer = setTimeout(() => { const now = left(); if (now !== before) look(now); else quit(); }, ms); };
    for (const bytes of rest) socket.write(bytes);
    if (!ended) socket.end();
    socket.resume();
    if (socket.writableFinished) wait(); else { socket.once("finish", wait); look(left()); }
    return;
  }
  // The relay ends its connection to the peer after what it was sent, once its client closes.
  const next = () => {
    while (rest.length) if (!socket.write(rest.shift()) && rest.length) { socket.once("drain", next); wait(); return; }
    quit();
  };
  socket.on("progress", () => { if (rest.length) wait(); });
  socket.resume();
  if (blocked && rest.length) { socket.once("drain", next); wait(); } else next();
}
