
import { useState, type ChangeEvent } from 'react';

const RECEIPTS = {
  '1.1.54': 'd24e464480ac40ea320cfccc759825e02b1ee9720bd65eaedf94775feff611b9',
  '1.1.46': '11679e0b0ff85b9fef6df4e3d440098aecf5fdf20e5d1c89b79ce6954809fc8a',
};

export default function ReleaseEvidence() {
  const [version, setVersion] = useState<keyof typeof RECEIPTS>('1.1.54');
  const [message, setMessage] = useState('');
  const [hash, setHash] = useState('');
  const expected = RECEIPTS[version];

  async function verify(event: ChangeEvent<HTMLInputElement>) {
    setMessage('');
    setHash('');

    const file = event.currentTarget.files?.[0];
    if (!file) return;

    if (file.size > 1048576) {
      setMessage('ERROR: File exceeds 1 MiB.');
      return;
    }

    try {
      const bytes = await file.arrayBuffer();
      const result = await crypto.subtle.digest('SHA-256', bytes);
      const calculated = Array.from(new Uint8Array(result))
        .map(x => x.toString(16).padStart(2, '0'))
        .join('');

      setHash(calculated);

      setMessage(calculated === expected
        ? `MATCH: Identical to the published v${version} receipt.`
        : 'MISMATCH: This file differs from the published receipt.');
    } catch {
      setMessage('ERROR: Unable to check the file.');
    }
  }

  return (
    <section className="verify-workspace"
      aria-labelledby="release-evidence-title">
      <div className="verify-form-intro">
        <span className="eyebrow">Release Evidence</span>
        <h2 id="release-evidence-title">
          Verify MCP AuthScan v{version}
        </h2>
        <p>
          Download verification-receipt.json from the{' '}
          <a href={`https://github.com/LHMisme420/mcp-authscan/releases/tag/v${version}`}>
            official GitHub Release
          </a>.
          Upload it below to compare its SHA-256.
        </p>
      </div>

      <div className="verify-form">
        <label htmlFor="receipt-version">Release receipt</label>
        <select id="receipt-version" value={version} onChange={event => {
          setVersion(event.currentTarget.value as keyof typeof RECEIPTS);
          setMessage('');
          setHash('');
        }}>
          <option value="1.1.54">1.1.54 — COUNTERPROOF EQE-1</option>
          <option value="1.1.46">1.1.46 — historical receipt</option>
        </select>
        <label htmlFor="regression-receipt">
          Upload verification receipt
        </label>
        <input
          id="regression-receipt"
          type="file"
          accept=".json,application/json"
          onChange={verify}
        />

        <p role="status" aria-live="polite">
          <strong>{message}</strong>
        </p>

        {hash && (
          <p style={{ overflowWrap: 'anywhere' }}>
            Computed SHA-256: <code>{hash}</code>
          </p>
        )}

        <p style={{ overflowWrap: 'anywhere' }}>
          Expected SHA-256: <code>{expected}</code>
        </p>

        <p>
          A match establishes file identity with the published
          release receipt. It does not independently prove
          the tests were executed, authenticate the publisher,
          or rerun the tests.
        </p>
      </div>
    </section>
  );
}
