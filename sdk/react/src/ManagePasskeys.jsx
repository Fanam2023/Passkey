import React, { useCallback, useEffect, useState } from "react";
import { usePasskey } from "./usePasskey.js";
import { KeyIcon, DeviceIcon, PhoneIcon, UsbKeyIcon, Spinner } from "./icons.jsx";
import { friendlyError } from "./messages.js";
import "./Passkey.css";

function describe(p) {
  const t = p.transports || [];
  const name = p.nickname || p.friendly_name;
  if (name) return { Icon: KeyIcon, title: name };
  if (t.includes("internal")) return { Icon: DeviceIcon, title: "This device", hint: "Face ID, Touch ID or Windows Hello" };
  if (t.includes("hybrid")) return { Icon: PhoneIcon, title: "Phone or tablet" };
  if (t.some((x) => ["usb", "nfc", "ble"].includes(x))) return { Icon: UsbKeyIcon, title: "Security key" };
  return { Icon: KeyIcon, title: "Passkey" };
}

function formatDate(value) {
  if (!value) return null;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return null;
  return d.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

function meta(p) {
  const created = formatDate(p.createdAt || p.created_at);
  const used = formatDate(p.lastUsedAt || p.last_used_at);
  const parts = [];
  const { hint } = describe(p);
  if (hint) parts.push(hint);
  if (created) parts.push(`Added ${created}`);
  if (used) parts.push(`Last used ${used}`);
  if (!created && !used) {
    const id = String(p.credentialID || p.id || "");
    parts.push(`ID ...${id.slice(-8)}`);
  }
  return parts.join(" · ");
}

/**
 * Account-settings section listing the user's passkeys, with add and remove.
 *
 * Props: everything usePasskey accepts (overrides <PasskeyHubProvider>) plus
 *   title, description   header text
 *   onChange(passkeys)   called after the list loads or changes
 * The signed-in user is identified by getAuthToken(); nothing else is needed.
 */
export function ManagePasskeys({
  title = "Passkeys",
  description = "Passkeys let you sign in with your fingerprint, face or device PIN instead of a password.",
  onChange,
  className = "",
  ...hookOptions
}) {
  const { client, register, isSupported, isLoading: isAdding } = usePasskey(hookOptions);

  const [items, setItems] = useState(null); // null = loading
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [confirmId, setConfirmId] = useState(null);
  const [busyId, setBusyId] = useState(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const list = await client.listPasskeys();
      setItems(list);
      if (onChange) onChange(list);
    } catch (err) {
      setItems([]);
      setError(err);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [client]);

  useEffect(() => {
    load();
  }, [load]);

  const add = async () => {
    setNotice(null);
    setError(null);
    try {
      await register();
      setNotice("Passkey added.");
      await load();
    } catch (err) {
      setError(err);
    }
  };

  const remove = async (credentialId) => {
    setBusyId(credentialId);
    setError(null);
    setNotice(null);
    try {
      await client.deletePasskey({ credentialId });
      setConfirmId(null);
      setNotice("Passkey removed.");
      await load();
    } catch (err) {
      setError(err);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <section className={`pk-manage ${className}`.trim()} aria-labelledby="pk-manage-title">
      <div className="pk-manage-head">
        <div>
          <h3 id="pk-manage-title">{title}</h3>
          <p>{description}</p>
        </div>
        {isSupported && (
          <button type="button" className="pk-btn pk-btn-primary pk-btn-sm" onClick={add} disabled={isAdding}>
            {isAdding ? <Spinner /> : <KeyIcon size={16} />}
            {isAdding ? "Waiting..." : "Add a passkey"}
          </button>
        )}
      </div>

      {items === null ? (
        <div style={{ padding: "1rem 1.25rem" }} aria-busy="true">
          <div className="pk-skeleton" style={{ width: "60%" }} />
          <div className="pk-skeleton" style={{ width: "35%" }} />
        </div>
      ) : items.length === 0 ? (
        <p className="pk-empty">
          {isSupported ? "You haven't added any passkeys yet." : "Passkeys aren't supported on this browser."}
        </p>
      ) : (
        <ul className="pk-list">
          {items.map((p) => {
            const id = p.credentialID || p.id;
            const { Icon, title: label } = describe(p);
            const confirming = confirmId === id;
            return (
              <li className="pk-item" key={id}>
                <span className="pk-item-icon">
                  <Icon />
                </span>
                <div className="pk-item-body">
                  <p className="pk-item-title">{label}</p>
                  <p className="pk-item-meta">{confirming ? "Remove this passkey? You can add it again later." : meta(p)}</p>
                </div>
                <div className="pk-item-actions">
                  {confirming ? (
                    <>
                      <button type="button" className="pk-btn pk-btn-ghost pk-btn-sm" onClick={() => setConfirmId(null)} disabled={busyId === id}>
                        Cancel
                      </button>
                      <button type="button" className="pk-btn pk-btn-danger pk-btn-sm" onClick={() => remove(id)} disabled={busyId === id}>
                        {busyId === id && <Spinner />}
                        Remove
                      </button>
                    </>
                  ) : (
                    <button type="button" className="pk-btn pk-btn-danger pk-btn-sm" onClick={() => setConfirmId(id)} aria-label={`Remove ${label}`}>
                      Remove
                    </button>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {(error || notice) && (
        <div className="pk-manage-foot">
          {error && (
            <div className="pk-alert pk-alert-error" role="alert">
              {friendlyError(error)}
            </div>
          )}
          {notice && !error && (
            <div className="pk-alert pk-alert-success" role="status">
              {notice}
            </div>
          )}
        </div>
      )}
    </section>
  );
}

export default ManagePasskeys;
