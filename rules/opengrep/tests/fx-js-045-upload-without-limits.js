const multer = require("multer");
const formidable = require("formidable");
const busboy = require("busboy");

// ruleid: fx-js-045-upload-without-limits
const upload = multer({ dest: "uploads/" });

// ruleid: fx-js-045-upload-without-limits
const memUpload = multer();

// ruleid: fx-js-045-upload-without-limits
const sizedOnly = multer({ storage: multer.diskStorage({ destination: "uploads/" }), limits: { fileSize: 1024 * 1024 } });

// ruleid: fx-js-045-upload-without-limits
const filteredOnly = multer({
  dest: "uploads/",
  fileFilter: (req, file, cb) => cb(null, file.mimetype === "image/png"),
});

// ok: fx-js-045-upload-without-limits
const safeUpload = multer({
  dest: "uploads/",
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => cb(null, ["image/png", "image/jpeg"].includes(file.mimetype)),
});

function handle(req, res) {
  // ruleid: fx-js-045-upload-without-limits
  const form = formidable({ uploadDir: "/tmp" });
  // ok: fx-js-045-upload-without-limits
  const safeForm = formidable({ uploadDir: "/tmp", maxFileSize: 2 * 1024 * 1024 });
  // ruleid: fx-js-045-upload-without-limits
  const legacy = new formidable.IncomingForm();
  // ruleid: fx-js-045-upload-without-limits
  const bb = busboy({ headers: req.headers });
  // ok: fx-js-045-upload-without-limits
  const safeBb = busboy({ headers: req.headers, limits: { fileSize: 1024 * 1024, files: 1 } });
  req.pipe(bb);
}
