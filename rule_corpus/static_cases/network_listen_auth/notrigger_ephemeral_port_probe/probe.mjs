import { createServer as createNetServer } from "node:net";

// Finds a free port by briefly binding an ephemeral port, then closes it.
export function freePort() {
  return new Promise((resolve, reject) => {
    const probe = createNetServer();
    probe.once("error", reject);
    probe.listen(0, () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}
