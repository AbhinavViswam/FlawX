// next.config.js
/** @type {import('next').NextConfig} */
const nextConfig = {
  images: {
    remotePatterns: [
      // ruleid: fx-nx-005-images-wildcard-host
      { protocol: "https", hostname: "**" },
      // ok: fx-nx-005-images-wildcard-host
      { protocol: "https", hostname: "cdn.example.com", pathname: "/images/**" },
      // ok: fx-nx-005-images-wildcard-host
      { protocol: "https", hostname: "**.example.com" },
    ],
  },
};

const legacyConfig = {
  images: {
    // ruleid: fx-nx-005-images-wildcard-host
    domains: ["images.example.com", "*"],
  },
};

const otherConfig = {
  // ruleid: fx-nx-005-images-wildcard-host
  images: { remotePatterns: [{ hostname: "*" }] },
};

const safeLegacy = {
  // ok: fx-nx-005-images-wildcard-host
  images: { domains: ["images.example.com"] },
};

module.exports = nextConfig;
