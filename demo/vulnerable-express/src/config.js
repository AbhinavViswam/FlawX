const https = require("https");

module.exports = {
  // FX-SEC-001: hardcoded cloud credential (FAKE demo value, not a real key).
  awsAccessKeyId: "AKIAFLAWXDEMOK3Y7Q2Z",
  region: "eu-west-1",
  // FX-JS-046: TLS certificate verification disabled for outgoing requests.
  httpsAgent: new https.Agent({ rejectUnauthorized: false }),
};
