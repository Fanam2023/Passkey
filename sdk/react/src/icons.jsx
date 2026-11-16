import React from "react";

const base = { fill: "none", stroke: "currentColor", strokeWidth: 2, strokeLinecap: "round", strokeLinejoin: "round", "aria-hidden": true };

export const KeyIcon = ({ size = 20 }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" {...base}>
    <circle cx="8" cy="15" r="4" />
    <path d="M10.85 12.15 19 4" />
    <path d="m18 5 2 2" />
    <path d="m15 8 2 2" />
  </svg>
);

export const FingerprintIcon = ({ size = 28 }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" {...base}>
    <path d="M12 11v3a8 8 0 0 1-1.2 4.2" />
    <path d="M8.5 21a12 12 0 0 0 1.5-5.5V11a2 2 0 0 1 4 0v1" />
    <path d="M17.3 19.5c.4-1.6.7-3.4.7-5.5v-3a6 6 0 0 0-9-5.2" />
    <path d="M6 8.5A6 6 0 0 0 6 11v3.5c0 1.2-.2 2.3-.6 3.4" />
    <path d="M3 13v-2a9 9 0 0 1 14.5-7.1" />
    <path d="M20.5 7.5A9 9 0 0 1 21 11v1" />
  </svg>
);

export const CheckIcon = ({ size = 18 }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" {...base}>
    <circle cx="12" cy="12" r="9" />
    <path d="m8.5 12 2.5 2.5 4.5-5" />
  </svg>
);

export const CloseIcon = ({ size = 18 }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" {...base}>
    <path d="M6 6l12 12M18 6 6 18" />
  </svg>
);

export const DeviceIcon = ({ size = 20 }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" {...base}>
    <rect x="3" y="4" width="18" height="12" rx="2" />
    <path d="M8 20h8M12 16v4" />
  </svg>
);

export const PhoneIcon = ({ size = 20 }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" {...base}>
    <rect x="6" y="2.5" width="12" height="19" rx="2.5" />
    <path d="M11 18h2" />
  </svg>
);

export const UsbKeyIcon = ({ size = 20 }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" {...base}>
    <rect x="7" y="9" width="10" height="12" rx="2" />
    <path d="M9 9V4h6v5M10.5 6h0M13.5 6h0" />
  </svg>
);

export const Spinner = () => <span className="pk-spinner" aria-hidden="true" />;
