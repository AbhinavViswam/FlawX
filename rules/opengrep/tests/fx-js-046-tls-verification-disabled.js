const https = require("https");
const axios = require("axios");

// ruleid: fx-js-046-tls-verification-disabled
const agent = new https.Agent({ rejectUnauthorized: false });

function call(url) {
  // ruleid: fx-js-046-tls-verification-disabled
  return axios.get(url, { httpsAgent: new https.Agent({ keepAlive: true, rejectUnauthorized: false }) });
}

// ruleid: fx-js-046-tls-verification-disabled
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

// ok: fx-js-046-tls-verification-disabled
const safeAgent = new https.Agent({ rejectUnauthorized: true });

// ok: fx-js-046-tls-verification-disabled
const caAgent = new https.Agent({ ca: process.env.INTERNAL_CA });
