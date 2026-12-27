
import { randomUUID, randomBytes } from "node:crypto";
import {
  paypalRequest,
  verifyPayPalWebhook,
  PLAN_CONFIG,
  PAYPAL_CONFIG_DOC,
  PAYPAL_ENV,
  testPayPalConnection,
  initializePayPalPlans
} from "./paypal.js";
import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import admin from "firebase-admin";
import { readFileSync } from "node:fs";

dotenv.config();

const app = express();
const PORT = process.env.PORT || 4000;

const allowedOrigins = (
  process.env.FRONTEND_ORIGINS ||
  "https://carinsur620.github.io"
)
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }

    console.error("CORS blocked origin:", origin);
    return callback(new Error("Origin not allowed by CORS"));
  },
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"],
  credentials: false,
  optionsSuccessStatus: 204
}));

app.options(/.*/, cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }

    return callback(new Error("Origin not allowed by CORS"));
  },
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"],
  credentials: false,
  optionsSuccessStatus: 204
}));

app.use(express.json({ limit: "100kb" }));

// -----------------------------------------------------------------------------
// FIREBASE ADMIN INITIALIZATION
// -----------------------------------------------------------------------------

const credentialsPath =
  process.env.FIREBASE_SERVICE_ACCOUNT_FILE ||
  "/etc/secrets/primeshield-firebase-admin.json";

const serviceAccount = JSON.parse(
  readFileSync(credentialsPath, "utf8")
);

if (serviceAccount.project_id !== "carinsurance-784eb") {
  throw new Error("Firebase service account belongs to the wrong project.");
}

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount)
});

const db = admin.firestore();
const firebaseAuth = admin.auth();
const FieldValue = admin.firestore.FieldValue;

// -----------------------------------------------------------------------------
// GENERAL HELPERS
// -----------------------------------------------------------------------------

function normalizeCode(value) {
  if (typeof value !== "string") return "";
  return value.trim().toUpperCase();
}

function safeNumber(value) {
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

function timestampToISO(value) {
  if (!value) return null;

  if (typeof value.toDate === "function") {
    return value.toDate().toISOString();
  }

  if (value instanceof Date) {
    return value.toISOString();
  }

  return null;
}

function serializeValue(value) {
  // Convert Firestore timestamps into ISO strings.
  if (value && typeof value.toDate === "function") {
    return value.toDate().toISOString();
  }

  // Convert JavaScript dates.
  if (value instanceof Date) {
    return value.toISOString();
  }

  // Preserve primitive values.
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return value;
  }

  // Recursively serialize arrays.
  if (Array.isArray(value)) {
    return value.map(serializeValue);
  }

  // Recursively serialize nested objects.
  if (typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, nestedValue]) => [
        key,
        serializeValue(nestedValue)
      ])
    );
  }

  return null;
}

function serializeDocument(snapshot) {
  const data = snapshot.data() || {};

  return {
    id: snapshot.id,
    ...serializeValue(data)
  };
}
async function getCustomerName(uid, userData = {}) {
  let displayName = "";

  if (uid) {
    try {
      const authUser = await firebaseAuth.getUser(uid);
      displayName = String(authUser.displayName || "").trim();
    } catch (error) {
      console.warn(
        "Unable to retrieve customer Auth profile:",
        uid,
        error.message
      );
    }
  }

  if (!displayName) {
    displayName = String(
      userData.displayName ||
      `${userData.firstName || ""} ${userData.lastName || ""}`
    ).trim();
  }

  return displayName || null;
}
async function getCollectionDocuments(collectionName, limit = 5000) {
  const snapshot = await db
    .collection(collectionName)
    .limit(limit)
    .get();

  return snapshot.docs.map(serializeDocument);
}

async function writeAdminActivity(req, action, details = {}) {
  try {
    await db.collection("adminActivity").add({
      action,
      adminUid: req.customer.uid,
      adminEmail: req.customer.email || null,
      details,
      createdAt: FieldValue.serverTimestamp()
    });
  } catch (error) {
    console.error("Admin activity log error:", error.message);
  }
}

// -----------------------------------------------------------------------------
// AUTHENTICATION AND ADMIN AUTHORIZATION
// -----------------------------------------------------------------------------

async function authenticateCustomer(req, res, next) {
  try {
    const authorization = req.headers.authorization || "";

    if (!authorization.startsWith("Bearer ")) {
      return res.status(401).json({
        success: false,
        message: "Authentication required."
      });
    }

    req.customer = await firebaseAuth.verifyIdToken(
      authorization.slice(7)
    );

    next();
  } catch (error) {
    console.error("Authentication error:", error.message);

    return res.status(401).json({
      success: false,
      message: "Invalid or expired session."
    });
  }
}

function requireAdmin(req, res, next) {
  if (req.customer?.admin !== true) {
    return res.status(403).json({
      success: false,
      message: "Administrator access denied."
    });
  }

  next();
}

const adminOnly = [
  authenticateCustomer,
  requireAdmin
];

// -----------------------------------------------------------------------------
// HEALTH AND ADMIN IDENTITY
// -----------------------------------------------------------------------------

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    service: "PrimeShield Backend",
    status: "running"
  });
});

app.get(
  "/api/paypal/test-connection",
  ...adminOnly,
  async (req, res) => {
    try {
      const result = await testPayPalConnection();
      return res.json(result);
    } catch (error) {
      console.error("PayPal connection test failed:", error.message);

      return res.status(500).json({
        success: false,
        error: error.message
      });
    }
  }
);

app.get(
  "/api/admin/me",
  ...adminOnly,
  (req, res) => {
    res.json({
      success: true,
      message: "Administrator access verified.",
      admin: {
        uid: req.customer.uid,
        email: req.customer.email || null
      }
    });
  }
);

app.post(
  "/api/paypal/initialize-plans",
  ...adminOnly,
  async (req, res) => {
    if (PAYPAL_ENV !== "live" && PAYPAL_ENV !== "sandbox") {
      return res.status(403).json({
        success: false,
        message: "PayPal environment is not configured correctly."
      });
    }

    try {
      const result = await initializePayPalPlans(db);
      return res.json(result);
    } catch (error) {
      console.error("PayPal plan initialization failed:", error.message);

      return res.status(500).json({
        success: false,
        message: error.message
      });
    }
  }
);

// -----------------------------------------------------------------------------
// ADMIN OVERVIEW
// -----------------------------------------------------------------------------

app.get(
  "/api/admin/overview",
  ...adminOnly,
  async (req, res) => {
    try {
      const [
        users,
        pendingPayments,
        registrationCodes,
        transactions
      ] = await Promise.all([
        getCollectionDocuments("users"),
        getCollectionDocuments("pendingPayments"),
        getCollectionDocuments("registrationCodes"),
        getCollectionDocuments("paymentTransactions")
      ]);

      const now = new Date();
      const monthStart = new Date(
        now.getFullYear(),
        now.getMonth(),
        1
      );

      const newCustomers = users.filter((user) => {
        return user.createdAt && new Date(user.createdAt) >= monthStart;
      }).length;

      const activeCustomers = users.filter(
        (user) => user.status === "active" && user.blocked !== true
      ).length;

      const waitingCustomers = users.filter(
        (user) => user.status === "waiting"
      ).length;

      const restrictedCustomers = users.filter(
        (user) => user.blocked === true
      ).length;

      const paidPayments = pendingPayments.filter(
        (payment) => payment.status === "paid"
      ).length;

      const openPayments = pendingPayments.filter(
        (payment) => [
          "created",
          "approval_pending"
        ].includes(payment.status)
      ).length;

      const approvalQueue = pendingPayments.filter(
        (payment) =>
          payment.status === "paid" &&
          payment.approvalStatus !== "approved" &&
          payment.approvalStatus !== "rejected"
      ).length;

      const monthlyTransactions = transactions.filter((transaction) => {
        return (
          transaction.createdAt &&
          new Date(transaction.createdAt) >= monthStart
        );
      });

      const monthlyRevenue = monthlyTransactions.reduce(
        (total, transaction) =>
          total + (safeNumber(transaction.amount) || 0),
        0
      );

      const totalRevenue = transactions.reduce(
        (total, transaction) =>
          total + (safeNumber(transaction.amount) || 0),
        0
      );

      const knownRevenueRecords = transactions.filter(
        (transaction) => safeNumber(transaction.amount) !== null
      ).length;

      const claimsCountSnapshot = await db
        .collection("claims")
        .count()
        .get();

      return res.json({
        success: true,
        generatedAt: new Date().toISOString(),
        data: {
          customers: {
            total: users.length,
            active: activeCustomers,
            waiting: waitingCustomers,
            restricted: restrictedCustomers,
            newThisMonth: newCustomers
          },
          payments: {
            pending: openPayments,
            paidCheckouts: paidPayments,
            transactionCount: transactions.length,
            approvalQueue
          },
          revenue: {
            total: Number(totalRevenue.toFixed(2)),
            thisMonth: Number(monthlyRevenue.toFixed(2)),
            currency: "USD",
            recordsWithKnownAmount: knownRevenueRecords,
            historicalDataComplete: false
          },
          registrationCodes: {
            total: registrationCodes.length,
            unused: registrationCodes.filter(
              (code) => code.status === "unused"
            ).length,
            used: registrationCodes.filter(
              (code) => code.status === "used"
            ).length,
            awaitingApproval: registrationCodes.filter(
              (code) =>
                code.approvalStatus !== "approved" &&
                code.approvalStatus !== "rejected"
            ).length
          },
          claims: {
            available: true,
            total: claimsCountSnapshot.data().count,
            message: "Claims database is connected."
          }
        }
      });
    } catch (error) {
      console.error("Admin overview error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to load administrator overview."
      });
    }
  }
);

// -----------------------------------------------------------------------------
// ADMIN CUSTOMER MANAGEMENT
// -----------------------------------------------------------------------------

app.get(
  "/api/admin/customers",
  ...adminOnly,
  async (req, res) => {
    try {
      const search = String(req.query.search || "")
        .trim()
        .toLowerCase();

      const status = String(req.query.status || "")
        .trim()
        .toLowerCase();

      const users = await getCollectionDocuments("users");

      let filtered = users.filter((user) => {
        const matchesSearch =
          !search ||
          String(user.email || "").toLowerCase().includes(search) ||
          String(user.id || "").toLowerCase().includes(search);

        const effectiveStatus = user.blocked === true
          ? "restricted"
          : String(user.status || "waiting").toLowerCase();

        const matchesStatus =
          !status ||
          status === "all" ||
          effectiveStatus === status;

        return matchesSearch && matchesStatus;
      });

      filtered.sort((a, b) => {
        return String(b.createdAt || "").localeCompare(
          String(a.createdAt || "")
        );
      });

      const total = filtered.length;
      const limit = Math.min(
        Math.max(Number.parseInt(req.query.limit, 10) || 100, 1),
        500
      );
      const offset = Math.max(
        Number.parseInt(req.query.offset, 10) || 0,
        0
      );

      filtered = filtered.slice(offset, offset + limit);

      return res.json({
        success: true,
        total,
        limit,
        offset,
        customers: filtered
      });
    } catch (error) {
      console.error("Admin customer list error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to load customers."
      });
    }
  }
);

app.get(
  "/api/admin/customers/:uid",
  ...adminOnly,
  async (req, res) => {
    try {
      const snapshot = await db
        .collection("users")
        .doc(req.params.uid)
        .get();

      if (!snapshot.exists) {
        return res.status(404).json({
          success: false,
          message: "Customer not found."
        });
      }

      return res.json({
        success: true,
        customer: serializeDocument(snapshot)
      });
    } catch (error) {
      console.error("Admin customer detail error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to load customer details."
      });
    }
  }
);

// Restrict or restore a customer account.
app.patch(
  "/api/admin/customers/:uid/status",
  ...adminOnly,
  async (req, res) => {
    try {
      const blocked = req.body?.blocked;

      if (typeof blocked !== "boolean") {
        return res.status(400).json({
          success: false,
          message: "A boolean blocked value is required."
        });
      }

      const userRef = db.collection("users").doc(req.params.uid);
      const snapshot = await userRef.get();

      if (!snapshot.exists) {
        return res.status(404).json({
          success: false,
          message: "Customer not found."
        });
      }

      await userRef.update({
        blocked,
        updatedAt: FieldValue.serverTimestamp()
      });

      await writeAdminActivity(
        req,
        blocked ? "CUSTOMER_RESTRICTED" : "CUSTOMER_RESTORED",
        { customerUid: req.params.uid }
      );

      return res.json({
        success: true,
        message: blocked
          ? "Customer account restricted."
          : "Customer account restored."
      });
    } catch (error) {
      console.error("Customer status update error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to update customer status."
      });
    }
  }
);

// -----------------------------------------------------------------------------
// ADMIN PAYMENT MONITORING
// -----------------------------------------------------------------------------

app.get(
  "/api/admin/payments",
  ...adminOnly,
  async (req, res) => {
    try {
      const [pendingPayments, transactions] = await Promise.all([
        getCollectionDocuments("pendingPayments"),
        getCollectionDocuments("paymentTransactions")
      ]);

      return res.json({
        success: true,
        pendingPayments,
        transactions
      });
    } catch (error) {
      console.error("Admin payments error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to load payment records."
      });
    }
  }
);

// -----------------------------------------------------------------------------
// ADMIN APPROVAL QUEUE
// -----------------------------------------------------------------------------

app.get(
  "/api/admin/approvals",
  ...adminOnly,
  async (req, res) => {
    try {
      const payments = await getCollectionDocuments("pendingPayments");

      const approvals = payments
        .filter((payment) => {
          return (
            payment.status === "paid" &&
            payment.approvalStatus !== "approved" &&
            payment.approvalStatus !== "rejected"
          );
        })
        .map((payment) => ({
          ...payment,
          approvalStatus: payment.approvalStatus || "pending"
        }))
        .sort((a, b) => {
          return String(b.paidAt || "").localeCompare(
            String(a.paidAt || "")
          );
        });

      return res.json({
        success: true,
        total: approvals.length,
        approvals
      });
    } catch (error) {
      console.error("Approval queue error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to load approval queue."
      });
    }
  }
);

// -----------------------------------------------------------------------------
// ADMIN APPROVE PAYMENT AND REGISTRATION CODE
// -----------------------------------------------------------------------------

app.post(
  "/api/admin/payments/:paymentId/approve",
  ...adminOnly,
  async (req, res) => {
    try {
      const paymentId = String(req.params.paymentId || "").trim();

      if (!paymentId || paymentId.length > 128) {
        return res.status(400).json({
          success: false,
          message: "Invalid payment reference."
        });
      }

      const paymentRef = db.collection("pendingPayments").doc(paymentId);

      const result = await db.runTransaction(async (transaction) => {
        const paymentSnapshot = await transaction.get(paymentRef);

        if (!paymentSnapshot.exists) {
          return {
            success: false,
            status: 404,
            message: "Payment record not found."
          };
        }

        const payment = paymentSnapshot.data();

        if (payment.status !== "paid") {
          return {
            success: false,
            status: 409,
            message: "Only verified paid subscriptions can be approved."
          };
        }

        if (!payment.registrationCode) {
          return {
            success: false,
            status: 409,
            message: "No registration code is attached to this payment."
          };
        }

        if (payment.approvalStatus === "rejected") {
          return {
            success: false,
            status: 409,
            message: "This payment has already been rejected."
          };
        }

        if (payment.approvalStatus === "approved") {
          return {
            success: false,
            status: 409,
            message: "This payment has already been approved."
          };
        }

        const code = normalizeCode(payment.registrationCode);
        const codeRef = db.collection("registrationCodes").doc(code);
        const codeSnapshot = await transaction.get(codeRef);

        if (!codeSnapshot.exists) {
          return {
            success: false,
            status: 404,
            message: "The registration code for this payment was not found."
          };
        }

        const codeData = codeSnapshot.data();

        if (codeData.status !== "unused") {
          return {
            success: false,
            status: 409,
            message: "This registration code is no longer available."
          };
        }

        if (codeData.approvalStatus === "rejected") {
          return {
            success: false,
            status: 409,
            message: "This registration code has already been rejected."
          };
        }

        transaction.update(codeRef, {
          approvalStatus: "approved",
          approvedBy: req.customer.uid,
          approvedByEmail: req.customer.email || null,
          approvedAt: FieldValue.serverTimestamp(),
          updatedAt: FieldValue.serverTimestamp()
        });

        transaction.update(paymentRef, {
          approvalStatus: "approved",
          approvedBy: req.customer.uid,
          approvedByEmail: req.customer.email || null,
          approvedAt: FieldValue.serverTimestamp(),
          updatedAt: FieldValue.serverTimestamp()
        });

        return {
          success: true,
          registrationCode: code,
          email: payment.email || codeData.email || null,
          planName: codeData.planName || null
        };
      });

      if (!result.success) {
        return res.status(result.status).json({
          success: false,
          message: result.message
        });
      }

      await writeAdminActivity(req, "PAYMENT_APPROVED", {
        paymentId,
        registrationCode: result.registrationCode,
        customerEmail: result.email,
        planName: result.planName
      });

      return res.json({
        success: true,
        message: "Payment approved. The registration code is now authorized.",
        registrationCode: result.registrationCode
      });
    } catch (error) {
      console.error("Payment approval error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to approve this payment."
      });
    }
  }
);

// -----------------------------------------------------------------------------
// ADMIN REJECT PAYMENT AND REGISTRATION CODE
// -----------------------------------------------------------------------------

app.post(
  "/api/admin/payments/:paymentId/reject",
  ...adminOnly,
  async (req, res) => {
    try {
      const paymentId = String(req.params.paymentId || "").trim();

      if (!paymentId || paymentId.length > 128) {
        return res.status(400).json({
          success: false,
          message: "Invalid payment reference."
        });
      }

      const reason = String(req.body?.reason || "")
        .trim()
        .slice(0, 500);

      const paymentRef = db.collection("pendingPayments").doc(paymentId);

      const result = await db.runTransaction(async (transaction) => {
        const paymentSnapshot = await transaction.get(paymentRef);

        if (!paymentSnapshot.exists) {
          return {
            success: false,
            status: 404,
            message: "Payment record not found."
          };
        }

        const payment = paymentSnapshot.data();

        if (payment.status !== "paid") {
          return {
            success: false,
            status: 409,
            message: "Only verified paid subscriptions can be reviewed."
          };
        }

        if (payment.approvalStatus === "approved") {
          return {
            success: false,
            status: 409,
            message: "This payment has already been approved."
          };
        }

        if (payment.approvalStatus === "rejected") {
          return {
            success: false,
            status: 409,
            message: "This payment has already been rejected."
          };
        }

        let codeRef = null;
        let codeSnapshot = null;
        let code = null;

        if (payment.registrationCode) {
          code = normalizeCode(payment.registrationCode);
          codeRef = db.collection("registrationCodes").doc(code);
          codeSnapshot = await transaction.get(codeRef);

          if (codeSnapshot.exists) {
            const codeData = codeSnapshot.data();

            if (codeData.status === "used") {
              return {
                success: false,
                status: 409,
                message: "This registration code has already been used and cannot be rejected."
              };
            }

            transaction.update(codeRef, {
              status: "rejected",
              approvalStatus: "rejected",
              rejectedBy: req.customer.uid,
              rejectedByEmail: req.customer.email || null,
              rejectionReason: reason || null,
              rejectedAt: FieldValue.serverTimestamp(),
              updatedAt: FieldValue.serverTimestamp()
            });
          }
        }

        transaction.update(paymentRef, {
          approvalStatus: "rejected",
          rejectedBy: req.customer.uid,
          rejectedByEmail: req.customer.email || null,
          rejectionReason: reason || null,
          rejectedAt: FieldValue.serverTimestamp(),
          updatedAt: FieldValue.serverTimestamp()
        });

        return {
          success: true,
          registrationCode: code,
          email: payment.email || null
        };
      });

      if (!result.success) {
        return res.status(result.status).json({
          success: false,
          message: result.message
        });
      }

      await writeAdminActivity(req, "PAYMENT_REJECTED", {
        paymentId,
        registrationCode: result.registrationCode,
        customerEmail: result.email,
        reason: reason || null
      });

      return res.json({
        success: true,
        message: "Payment review rejected. Its registration code cannot be used."
      });
    } catch (error) {
      console.error("Payment rejection error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to reject this payment."
      });
    }
  }
);

// -----------------------------------------------------------------------------
// ADMIN REGISTRATION CODE MANAGEMENT
// -----------------------------------------------------------------------------

app.get(
  "/api/admin/registration-codes",
  ...adminOnly,
  async (req, res) => {
    try {
      const codes = await getCollectionDocuments("registrationCodes");

      codes.sort((a, b) => {
        return String(b.createdAt || "").localeCompare(
          String(a.createdAt || "")
        );
      });

      return res.json({
        success: true,
        total: codes.length,
        codes
      });
    } catch (error) {
      console.error("Registration code admin error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to load registration codes."
      });
    }
  }
);

// -----------------------------------------------------------------------------
// ADMIN ACTIVITY LOG
// -----------------------------------------------------------------------------

app.get(
  "/api/admin/activity",
  ...adminOnly,
  async (req, res) => {
    try {
      const limit = Math.min(
        Math.max(Number.parseInt(req.query.limit, 10) || 100, 1),
        500
      );

      const snapshot = await db
        .collection("adminActivity")
        .orderBy("createdAt", "desc")
        .limit(limit)
        .get();

      return res.json({
        success: true,
        activities: snapshot.docs.map(serializeDocument)
      });
    } catch (error) {
      console.error("Admin activity error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to load activity history."
      });
    }
  }
);

// -----------------------------------------------------------------------------
// REGISTRATION CODE VALIDATION
// -----------------------------------------------------------------------------

async function checkRegistrationCode(code, email = null) {
  const codeRef = db.collection("registrationCodes").doc(code);
  const snapshot = await codeRef.get();

  if (!snapshot.exists) {
    return {
      valid: false,
      message: "Invalid registration code."
    };
  }

  const data = snapshot.data();
  if (
  email &&
  String(data.email || "").trim().toLowerCase() !==
  String(email).trim().toLowerCase()
) {
  return {
    valid: false,
    message: "This registration code belongs to a different purchase email address."
  };
}

  if (data.approvalStatus === "rejected" || data.status === "rejected") {
    return {
      valid: false,
      message: "This registration code has been rejected. Please contact PrimeShield support."
    };
  }

  if (data.approvalStatus !== "approved") {
    return {
      valid: false,
      message: "Your payment has been received. Your registration code is awaiting administrator approval."
    };
  }

  if (data.status !== "unused") {
    return {
      valid: false,
      message: "This registration code has already been used or is unavailable."
    };
  }

  if (
    data.expiresAt &&
    typeof data.expiresAt.toMillis === "function" &&
    data.expiresAt.toMillis() <= Date.now()
  ) {
    return {
      valid: false,
      message: "This registration code has expired."
    };
  }

  if (!data.planCode || !data.planName || data.planPrice == null) {
    return {
      valid: false,
      message: "This registration code is not configured correctly. Contact support."
    };
  }

  return {
    valid: true,
    planCode: data.planCode,
    planName: data.planName,
    planPrice: data.planPrice
  };
}

app.post("/api/registration/validate", async (req, res) => {
  try {
    const code = normalizeCode(req.body?.registrationCode);

    if (!code || code.length > 64) {
      return res.status(400).json({
        success: false,
        message: "Please enter a valid registration code."
      });
    }

   const email = String(req.body?.email || "")
  .trim()
  .toLowerCase();

const result = await checkRegistrationCode(code, email);

    if (!result.valid) {
      return res.status(400).json({
        success: false,
        message: result.message
      });
    }

    return res.json({
      success: true,
      message: "Registration code verified.",
      plan: {
        planCode: result.planCode,
        planName: result.planName,
        planPrice: result.planPrice
      }
    });
  } catch (error) {
    console.error("Registration code validation error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to verify registration code."
    });
  }
});

// -----------------------------------------------------------------------------
// CUSTOMER REGISTRATION
// -----------------------------------------------------------------------------

app.post("/api/register", authenticateCustomer, async (req, res) => {
  try {
    const code = normalizeCode(req.body?.registrationCode);
    const uid = req.customer.uid;
    const email = req.customer.email || null;

    if (!code || code.length > 64) {
      return res.status(400).json({
        success: false,
        message: "A valid registration code is required."
      });
    }

    // Get the verified Firebase Authentication profile.
    const authUser = await firebaseAuth.getUser(uid);

    const displayName = String(
      authUser.displayName || ""
    ).trim();

    const nameParts = displayName.split(/\s+/).filter(Boolean);

    const firstName = nameParts.shift() || "";
    const lastName = nameParts.join(" ");

    const codeRef = db.collection("registrationCodes").doc(code);
    const userRef = db.collection("users").doc(uid);

    const result = await db.runTransaction(async (transaction) => {
      const codeSnapshot = await transaction.get(codeRef);
      const userSnapshot = await transaction.get(userRef);

      if (!codeSnapshot.exists) {
        return {
          success: false,
          status: 400,
          message: "Invalid registration code."
        };
      }

      if (userSnapshot.exists) {
        return {
          success: false,
          status: 409,
          message: "A customer profile already exists for this account."
        };
      }

      const codeData = codeSnapshot.data();
      if (
  String(codeData.email || "").trim().toLowerCase() !==
  String(email || "").trim().toLowerCase()
) {
  return {
    success: false,
    status: 403,
    message: "This registration code must be used with the email address from the original purchase."
  };
}

      if (
        codeData.approvalStatus === "rejected" ||
        codeData.status === "rejected"
      ) {
        return {
          success: false,
          status: 403,
          message: "This registration code has been rejected. Please contact PrimeShield support."
        };
      }

      if (codeData.approvalStatus !== "approved") {
        return {
          success: false,
          status: 403,
          message: "Your payment is awaiting administrator approval. Registration is not available yet."
        };
      }

      if (codeData.status !== "unused") {
        return {
          success: false,
          status: 409,
          message: "This registration code has already been used or is unavailable."
        };
      }

      if (
        codeData.expiresAt &&
        typeof codeData.expiresAt.toMillis === "function" &&
        codeData.expiresAt.toMillis() <= Date.now()
      ) {
        return {
          success: false,
          status: 400,
          message: "This registration code has expired."
        };
      }

      if (
        !codeData.planCode ||
        !codeData.planName ||
        codeData.planPrice == null
      ) {
        return {
          success: false,
          status: 400,
          message: "This registration code is not configured correctly."
        };
      }

      transaction.update(codeRef, {
        status: "used",
        usedBy: uid,
        usedByEmail: email,
        usedAt: FieldValue.serverTimestamp()
      });

      transaction.set(userRef, {
        email,

        firstName: firstName || null,
        lastName: lastName || null,
        displayName: displayName || null,

        planCode: codeData.planCode,
        planName: codeData.planName,
        planPrice: codeData.planPrice,
        registrationCode: code,
        subscriptionId: codeData.subscriptionId || null,
       status: "active",
subscriptionStatus: codeData.subscriptionStatus || "ACTIVE",
        blocked: false,
        createdAt: FieldValue.serverTimestamp(),
        updatedAt: FieldValue.serverTimestamp()
      });

      return {
        success: true,
        planName: codeData.planName
      };
    });

    if (!result.success) {
      return res.status(result.status).json({
        success: false,
        message: result.message
      });
    }

    return res.status(201).json({
      success: true,
      message: "Customer account registered successfully.",
      planName: result.planName
    });

  } catch (error) {
    console.error("Customer registration error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to complete customer registration."
    });
  }
});

// -----------------------------------------------------------------------------
// CUSTOMER PROFILE
// -----------------------------------------------------------------------------

app.get("/api/me", authenticateCustomer, async (req, res) => {
  try {
    const snapshot = await db
      .collection("users")
      .doc(req.customer.uid)
      .get();

    if (!snapshot.exists) {
      return res.status(404).json({
        success: false,
        message: "Customer profile not found."
      });
    }

    const data = snapshot.data();

    if (data.blocked === true) {
      return res.status(403).json({
        success: false,
        message: "This account has been restricted."
      });
    }

    return res.json({
      success: true,
      profile: {
        email: data.email || req.customer.email || null,
        planCode: data.planCode || null,
        planName: data.planName || null,
        planPrice: data.planPrice ?? null,
        status: data.status || "pending",
        createdAt: data.createdAt || null
      }
    });
  } catch (error) {
    console.error("Profile error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to retrieve customer profile."
    });
  }
});

// -----------------------------------------------------------------------------
// PAYPAL SUBSCRIPTION CHECKOUT
// -----------------------------------------------------------------------------

app.post("/api/payments/subscriptions", async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const planCode = String(req.body?.planCode || "").trim().toUpperCase();

    const allowedPlans = ["BASIC", "STANDARD", "PREMIUM"];

    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({
        success: false,
        message: "Please provide a valid email address."
      });
    }

    if (!allowedPlans.includes(planCode)) {
      return res.status(400).json({
        success: false,
        message: "Please select a valid PrimeShield plan."
      });
    }

    const configSnapshot = await db
      .collection("system")
      .doc(PAYPAL_CONFIG_DOC)
      .get();

    if (!configSnapshot.exists) {
      return res.status(500).json({
        success: false,
        message: "PayPal billing configuration is unavailable."
      });
    }

    const config = configSnapshot.data();
    const paypalPlanId = config.plans?.[planCode];

    if (!paypalPlanId) {
      return res.status(500).json({
        success: false,
        message: "The selected PayPal plan is not configured."
      });
    }

    const customId = randomUUID();
    const pendingRef = db.collection("pendingPayments").doc(customId);

    await pendingRef.set({
      customId,
      email,
      planCode,
      status: "created",
      approvalStatus: "not_paid",
      createdAt: FieldValue.serverTimestamp()
    });

    const subscription = await paypalRequest(
      "/v1/billing/subscriptions",
      "POST",
      {
        plan_id: paypalPlanId,
        custom_id: customId,
        subscriber: {
          email_address: email
        },
        application_context: {
          brand_name: "PrimeShield",
          user_action: "SUBSCRIBE_NOW",
          shipping_preference: "NO_SHIPPING",
         return_url: `https://primeshield.international/payment-success.html?checkout=${encodeURIComponent(customId)}`,
cancel_url: "https://primeshield.international/plans.html"
        }
      },
      customId
    );

    const approvalLink = subscription.links?.find(
      (link) => link.rel === "approve"
    )?.href;

    if (!subscription.id || !approvalLink) {
      throw new Error("PayPal did not return a subscription approval link.");
    }

    await pendingRef.update({
      subscriptionId: subscription.id,
      approvalUrl: approvalLink,
      status: "approval_pending",
      updatedAt: FieldValue.serverTimestamp()
    });

    return res.status(201).json({
      success: true,
      subscriptionId: subscription.id,
      approvalUrl: approvalLink
    });
  } catch (error) {
    console.error("Subscription creation error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to create your subscription. Please try again."
    });
  }
});

// -----------------------------------------------------------------------------
// CUSTOMER PAYMENT CONFIRMATION AND REGISTRATION CODE RETRIEVAL
// -----------------------------------------------------------------------------

app.get("/api/payments/registration-status", async (req, res) => {
  try {
    res.set("Cache-Control", "no-store");

    const checkout = String(req.query.checkout || "").trim();

    // The checkout reference is a randomly generated UUID.
    if (
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(checkout)
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid checkout reference."
      });
    }

    const paymentSnapshot = await db
      .collection("pendingPayments")
      .doc(checkout)
      .get();

    if (!paymentSnapshot.exists) {
      return res.status(404).json({
        success: false,
        message: "Checkout could not be found."
      });
    }

    const payment = paymentSnapshot.data();

    if (payment.approvalStatus === "rejected") {
      return res.json({
        success: true,
        status: "rejected",
        message: "This payment requires assistance from PrimeShield support."
      });
    }

    // Never release a code before the verified webhook approves it.
    if (
      payment.status !== "paid" ||
      payment.approvalStatus !== "approved" ||
      !payment.registrationCode
    ) {
      return res.json({
        success: true,
        status: "pending",
        message: "We are verifying your payment. Please wait."
      });
    }

    const registrationCode = normalizeCode(payment.registrationCode);

    const codeSnapshot = await db
      .collection("registrationCodes")
      .doc(registrationCode)
      .get();

    if (
      !codeSnapshot.exists ||
      codeSnapshot.data().approvalStatus !== "approved"
    ) {
      return res.json({
        success: true,
        status: "pending",
        message: "Your registration code is being prepared."
      });
    }

    return res.json({
      success: true,
      status: "approved",
      registrationCode,
      planName: payment.planName || codeSnapshot.data().planName || null
    });

  } catch (error) {
    console.error("Payment confirmation lookup error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Unable to check payment confirmation."
    });
  }
});

// -----------------------------------------------------------------------------
// PAYPAL WEBHOOK HELPERS
// -----------------------------------------------------------------------------

function getPayPalSubscriptionId(event) {
  const resource = event?.resource || {};

  return (
    resource.billing_agreement_id ||
    resource.subscription_id ||
    (String(event?.event_type || "").startsWith("BILLING.SUBSCRIPTION.")
      ? resource.id
      : null)
  );
}

function getPayPalPaymentAmount(resource) {
  const amountObject = resource?.amount || {};
  const rawAmount = amountObject.value ?? amountObject.total ?? null;
  const rawCurrency =
    amountObject.currency_code ?? amountObject.currency ?? null;

  return {
    amount: safeNumber(rawAmount),
    currency: rawCurrency ? String(rawCurrency).toUpperCase() : null
  };
}

async function findPendingPaymentForSubscription(subscriptionId, customId) {
  if (customId) {
    const direct = await db.collection("pendingPayments").doc(customId).get();
    if (direct.exists) return direct;
  }

  const matches = await db.collection("pendingPayments")
    .where("subscriptionId", "==", subscriptionId)
    .limit(1)
    .get();

  return matches.empty ? null : matches.docs[0];
}

async function findCustomerForSubscription(subscriptionId, email) {
  let snapshot = await db.collection("users")
    .where("subscriptionId", "==", subscriptionId)
    .limit(1)
    .get();

  if (!snapshot.empty) return snapshot.docs[0].ref;

  if (email) {
    snapshot = await db.collection("users")
      .where("email", "==", email)
      .limit(1)
      .get();

    if (!snapshot.empty) return snapshot.docs[0].ref;
  }

  return null;
}

// -----------------------------------------------------------------------------
// PAYPAL WEBHOOK
// -----------------------------------------------------------------------------

app.post("/api/paypal/webhook", async (req, res) => {
  try {
    const event = req.body;

    if (!event?.id || !event?.event_type || !event?.resource) {
      return res.status(400).json({
        success: false,
        message: "Invalid webhook event."
      });
    }

    const verified = await verifyPayPalWebhook(req.headers, event);

    if (!verified) {
      console.error("PayPal webhook signature verification failed.");

      return res.status(401).json({
        success: false,
        message: "Webhook verification failed."
      });
    }

    const eventType = event.event_type;
    const resource = event.resource;
    const eventRef = db.collection("processedPayPalEvents").doc(event.id);

    // -------------------------------------------------------------------------
    // SUBSCRIPTION LIFECYCLE EVENTS
    // -------------------------------------------------------------------------

    const lifecycleStatuses = {
      "BILLING.SUBSCRIPTION.ACTIVATED": "active",
      "BILLING.SUBSCRIPTION.CANCELLED": "cancelled",
      "BILLING.SUBSCRIPTION.SUSPENDED": "suspended",
      "BILLING.SUBSCRIPTION.PAYMENT.FAILED": "past_due"
    };

    if (Object.prototype.hasOwnProperty.call(lifecycleStatuses, eventType)) {
      const subscriptionId = getPayPalSubscriptionId(event);

      if (!subscriptionId) {
        console.error(
          "PayPal subscription event has no subscription ID:",
          eventType
        );

        return res.status(200).json({
          success: true,
          message: "Subscription event received without a subscription ID."
        });
      }

      let subscriptionDetails = null;

      try {
        subscriptionDetails = await paypalRequest(
          `/v1/billing/subscriptions/${encodeURIComponent(subscriptionId)}`
        );
      } catch (lookupError) {
        console.error(
          "Unable to retrieve PayPal subscription:",
          lookupError.message
        );

        return res.status(500).json({
          success: false,
          message: "Unable to verify subscription details."
        });
      }

      const customId =
        subscriptionDetails.custom_id || resource.custom_id || null;

      const pendingSnapshot = await findPendingPaymentForSubscription(
        subscriptionId,
        customId
      );

      const pendingRef = pendingSnapshot?.ref || null;

      const pendingData = pendingSnapshot?.exists
        ? pendingSnapshot.data()
        : null;

      const customerRef = await findCustomerForSubscription(
        subscriptionId,
        pendingData?.email ||
          subscriptionDetails.subscriber?.email_address ||
          null
      );

      const newStatus = lifecycleStatuses[eventType];

      await db.runTransaction(async (transaction) => {
        const existingEvent = await transaction.get(eventRef);

        if (existingEvent.exists) return;

        let currentPending = null;
        let currentCustomer = null;

        if (pendingRef) {
          currentPending = await transaction.get(pendingRef);
        }

        if (customerRef) {
          currentCustomer = await transaction.get(customerRef);
        }

        if (pendingRef && currentPending?.exists) {
          transaction.update(pendingRef, {
            subscriptionStatus: newStatus,
            subscriptionEventType: eventType,
            subscriptionStatusUpdatedAt: FieldValue.serverTimestamp(),
            updatedAt: FieldValue.serverTimestamp()
          });
        }

        if (customerRef && currentCustomer?.exists) {
          transaction.update(customerRef, {
            subscriptionId,
            subscriptionStatus: newStatus,
            subscriptionEventType: eventType,
            subscriptionStatusUpdatedAt: FieldValue.serverTimestamp(),
            updatedAt: FieldValue.serverTimestamp()
          });
        }

        transaction.create(eventRef, {
          eventType,
          subscriptionId,
          customId,
          status: "processed",
          receivedAt: FieldValue.serverTimestamp()
        });
      });

      console.log(
        "PayPal subscription event processed:",
        eventType,
        subscriptionId
      );

      return res.status(200).json({
        success: true,
        message: "Subscription event processed."
      });
    }

    // -------------------------------------------------------------------------
    // INITIAL PAYMENT AND RECURRING RENEWAL PAYMENTS
    // -------------------------------------------------------------------------

    if (eventType === "PAYMENT.SALE.COMPLETED") {
      const subscriptionId = getPayPalSubscriptionId(event);

      if (!subscriptionId) {
        console.error("Completed payment webhook has no subscription ID.");

        return res.status(200).json({
          success: true,
          message: "Payment event received without a subscription reference."
        });
      }

      const subscription = await paypalRequest(
        `/v1/billing/subscriptions/${encodeURIComponent(subscriptionId)}`
      );

      const customId = subscription.custom_id;

      if (!customId) {
        return res.status(200).json({
          success: true,
          message: "Subscription reference is missing."
        });
      }

      const pendingSnapshot = await findPendingPaymentForSubscription(
        subscriptionId,
        customId
      );

      if (!pendingSnapshot?.exists) {
        console.error(
          "No pending payment found for subscription:",
          subscriptionId
        );

        return res.status(200).json({
          success: true,
          message: "No matching pending checkout was found."
        });
      }

      const pending = pendingSnapshot.data();
      const pendingRef = pendingSnapshot.ref;
      const plan = PLAN_CONFIG[pending.planCode];

      if (
        !plan ||
        pending.subscriptionId !== subscriptionId ||
        !pending.email
      ) {
        console.error("Pending payment details do not match.");

        return res.status(200).json({
          success: true,
          message: "Pending payment details could not be verified."
        });
      }

      const { amount: paymentAmount, currency } =
        getPayPalPaymentAmount(resource);

      if (paymentAmount === null || currency !== "USD") {
        console.error(
          "PayPal payment amount or currency is invalid:",
          event.id
        );

        return res.status(200).json({
          success: true,
          message: "Payment amount or currency could not be verified."
        });
      }

      // Verify that the received payment matches the selected plan price.
      const expectedAmount = Number(plan.price);

      const receivedCents = Math.round(paymentAmount * 100);
      const expectedCents = Math.round(expectedAmount * 100);

      if (
        !Number.isFinite(expectedAmount) ||
        receivedCents !== expectedCents
      ) {
        console.error("PayPal payment amount mismatch:", {
          eventId: event.id,
          planCode: pending.planCode,
          expectedAmount: expectedAmount.toFixed(2),
          receivedAmount: paymentAmount
        });

        return res.status(200).json({
          success: true,
          message: "Payment amount does not match the selected PrimeShield plan. No registration code was created."
        });
      }

      const transactionRef =
        db.collection("paymentTransactions").doc(event.id);

      const registrationCode =
        `PS-${randomBytes(6).toString("hex").toUpperCase()}`;

      const codeRef =
        db.collection("registrationCodes").doc(registrationCode);

      const customerRef = await findCustomerForSubscription(
        subscriptionId,
        pending.email
      );

      await db.runTransaction(async (transaction) => {
        const existingEvent = await transaction.get(eventRef);
        const currentPending = await transaction.get(pendingRef);
        const existingTransaction = await transaction.get(transactionRef);
        const existingCode = await transaction.get(codeRef);

        const customerSnapshot = customerRef
          ? await transaction.get(customerRef)
          : null;

        if (existingEvent.exists) return;

        if (!currentPending.exists) {
          throw new Error("Pending payment no longer exists.");
        }

        if (existingTransaction.exists) {
          transaction.create(eventRef, {
            eventType,
            subscriptionId,
            status: "duplicate_transaction",
            receivedAt: FieldValue.serverTimestamp()
          });

          return;
        }

        const currentData = currentPending.data();
        const isInitialPayment = currentData.status !== "paid";

        if (currentData.subscriptionId !== subscriptionId) {
          throw new Error(
            "Subscription ID does not match the pending checkout."
          );
        }

        if (isInitialPayment && existingCode.exists) {
          throw new Error("Registration code collision. Retry the webhook.");
        }

       if (isInitialPayment) {
  const approvalTimestamp = FieldValue.serverTimestamp();

  transaction.create(codeRef, {
    status: "unused",
    approvalStatus: "approved",

    planCode: pending.planCode,
    planName: plan.name,
    planPrice: Number(plan.price),

    email: pending.email,
    subscriptionId,
    subscriptionStatus: subscription.status || "ACTIVE",

    paymentEventId: event.id,

    approvalMethod: "automatic",
    approvedBy: "paypal_webhook",
    approvedAt: approvalTimestamp,

    createdAt: FieldValue.serverTimestamp()
  });

  transaction.update(pendingRef, {
    status: "paid",
    approvalStatus: "approved",

    paymentEventId: event.id,
    registrationCode,

    approvalMethod: "automatic",
    approvedBy: "paypal_webhook",
    approvedAt: approvalTimestamp,

    paidAt: FieldValue.serverTimestamp(),
    subscriptionStatus: subscription.status || "ACTIVE",

    updatedAt: FieldValue.serverTimestamp()
  });

        } else {
          transaction.update(pendingRef, {
            lastPaymentEventId: event.id,
            lastPaymentAt: FieldValue.serverTimestamp(),
            subscriptionStatus: subscription.status || "ACTIVE",
            updatedAt: FieldValue.serverTimestamp()
          });
        }

        transaction.create(transactionRef, {
          paypalEventId: event.id,
          paypalPaymentId: resource.id || null,
          subscriptionId,
          customId,
          email: pending.email,
          planCode: pending.planCode,
          planName: plan.name,
          amount: paymentAmount,
          currency,
          paymentStatus: "completed",
          paymentType: isInitialPayment ? "initial" : "renewal",
          createdAt: FieldValue.serverTimestamp()
        });

        transaction.create(eventRef, {
          eventType,
          subscriptionId,
          registrationCode: isInitialPayment ? registrationCode : null,
          paymentType: isInitialPayment ? "initial" : "renewal",
          receivedAt: FieldValue.serverTimestamp(),
          status: "processed"
        });

        if (customerRef && customerSnapshot?.exists) {
          transaction.update(customerRef, {
            subscriptionId,
            subscriptionStatus: subscription.status || "ACTIVE",
            lastPaymentAt: FieldValue.serverTimestamp(),
            updatedAt: FieldValue.serverTimestamp()
          });
        }
      });

      console.log(
        "PayPal completed-payment webhook processed:",
        event.id
      );

      return res.status(200).json({
        success: true,
        message: "Payment event processed."
      });
    }

    // -------------------------------------------------------------------------
    // OTHER SIGNED PAYPAL EVENTS
    // -------------------------------------------------------------------------

    console.log(
      "PayPal webhook acknowledged without action:",
      eventType
    );

    return res.status(200).json({
      success: true,
      message: "Webhook received; no action is configured for this event type."
    });
  } catch (error) {
    console.error("PayPal webhook processing error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Webhook processing failed."
    });
  }
});

// -----------------------------------------------------------------------------
// PRIME SHIELD CLAIMS CENTER
// -----------------------------------------------------------------------------

// -----------------------------------------------------------------------------
// PRIME SHIELD CLAIMS CENTER
// -----------------------------------------------------------------------------

function cleanClaimText(value, maxLength = 1000) {
  if (typeof value !== "string") return "";
  return value.trim().slice(0, maxLength);
}

// CUSTOMER: SUBMIT A CLAIM
app.post(
  "/api/claims",
  authenticateCustomer,
  async (req, res) => {
    try {
      const uid = req.customer.uid;

      // Verify the authenticated customer exists.
      const userRef = db.collection("users").doc(uid);
      const userSnapshot = await userRef.get();

      if (!userSnapshot.exists) {
        return res.status(404).json({
          success: false,
          message: "Customer profile not found."
        });
      }

      const user = userSnapshot.data();

      if (user.blocked === true) {
        return res.status(403).json({
          success: false,
          message: "This account has been restricted."
        });
      }

      // Read and sanitize submitted information.
      const incidentDate = cleanClaimText(
        req.body?.incidentDate,
        20
      );

     const vehicleYear = String(
  req.body?.vehicleYear ?? ""
).trim();

      const vehicleMake = cleanClaimText(
        req.body?.vehicleMake,
        60
      );

      const vehicleModel = cleanClaimText(
        req.body?.vehicleModel,
        60
      );

      const vin = cleanClaimText(
        req.body?.vin,
        30
      ).toUpperCase();

      const mileage = safeNumber(req.body?.mileage);

      const issueDescription = cleanClaimText(
        req.body?.issueDescription,
        5000
      );

      const repairShop = cleanClaimText(
        req.body?.repairShop,
        150
      );

      const contactPhone = cleanClaimText(
        req.body?.contactPhone,
        40
      );

      // Required information.
      // VIN and repair shop are intentionally optional.
     // Required information.
// VIN and repair shop are intentionally optional.

const validationChecks = {
  incidentDate: Boolean(incidentDate),
  vehicleYear: Boolean(vehicleYear),
  vehicleMake: Boolean(vehicleMake),
  vehicleModel: Boolean(vehicleModel),
  mileageNotNull: mileage !== null,
  mileageInteger: mileage !== null && Number.isInteger(mileage),
  mileageMinimum: mileage !== null && mileage >= 0,
  mileageMaximum: mileage !== null && mileage <= 2000000,
  contactPhone: Boolean(contactPhone),
  issueDescription: Boolean(issueDescription),
  descriptionMinimumLength: issueDescription.length >= 20
};

const failedChecks = Object.entries(validationChecks)
  .filter(([, passed]) => !passed)
  .map(([field]) => field);

if (failedChecks.length > 0) {
  console.error("CLAIM VALIDATION FAILED:", {
    failedChecks,
    vehicleYear,
    mileage,
    issueDescriptionLength: issueDescription.length,
    hasContactPhone: Boolean(contactPhone),
    hasIncidentDate: Boolean(incidentDate)
  });

  return res.status(400).json({
    success: false,
    message: "Please complete all required claim information.",
    failedFields: failedChecks
  });
}
      // Validate vehicle year.
      const yearNumber = Number(vehicleYear);

      if (
        !Number.isInteger(yearNumber) ||
        yearNumber < 1900 ||
        yearNumber > new Date().getFullYear() + 1
      ) {
        return res.status(400).json({
          success: false,
          message: "Please provide a valid vehicle year."
        });
      }

      // Validate VIN only when the customer provides one.
      if (
        vin &&
        !/^[A-HJ-NPR-Z0-9]{11,17}$/.test(vin)
      ) {
        return res.status(400).json({
          success: false,
          message: "Please enter a valid VIN or leave the field blank."
        });
      }

      // Validate incident date format.
      if (!/^\d{4}-\d{2}-\d{2}$/.test(incidentDate)) {
        return res.status(400).json({
          success: false,
          message: "Please provide a valid incident date."
        });
      }

      const parsedDate = new Date(
        `${incidentDate}T00:00:00.000Z`
      );

      if (
        Number.isNaN(parsedDate.getTime()) ||
        parsedDate.toISOString().slice(0, 10) !== incidentDate
      ) {
        return res.status(400).json({
          success: false,
          message: "Please provide a valid incident date."
        });
      }

      if (parsedDate.getTime() > Date.now()) {
        return res.status(400).json({
          success: false,
          message: "The incident date cannot be in the future."
        });
      }

     // Retrieve the customer's name.
const customerName = await getCustomerName(uid, user);

// Create claim record.
const claimRef = db.collection("claims").doc();

await claimRef.set({
  claimId: claimRef.id,

  customerUid: uid,
  customerName,
  customerEmail: req.customer.email || user.email || null,

  vehicle: {
    year: vehicleYear,
    make: vehicleMake,
    model: vehicleModel,
    vin: vin || null,
    mileage
  },

  incidentDate,
  issueDescription,
  repairShop: repairShop || null,
  contactPhone,

  status: "pending",
  adminNotes: null,

  createdAt: FieldValue.serverTimestamp(),
  updatedAt: FieldValue.serverTimestamp()
});
      return res.status(201).json({
        success: true,
        message: "Your claim has been submitted successfully.",
        referenceNumber: claimRef.id,
        claimId: claimRef.id
      });

    } catch (error) {
      console.error("Claim submission error:", error.message);

      return res.status(500).json({
        success: false,
        message: "Unable to submit your claim. Please try again."
      });
    }
  }
);
// CUSTOMER: VIEW THEIR OWN CLAIMS
app.get(
  "/api/claims/my",
  authenticateCustomer,
  async (req, res) => {
    try {
      const snapshot = await db
        .collection("claims")
        .where("customerUid", "==", req.customer.uid)
        .get();

      const claims = snapshot.docs
        .map(serializeDocument)
        .sort((a, b) =>
          String(b.createdAt || "").localeCompare(
            String(a.createdAt || "")
          )
        );

      return res.json({
        success: true,
        total: claims.length,
        claims
      });

    } catch (error) {
      console.error(
        "Customer claims error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        message: "Unable to retrieve your claims."
      });
    }
  }
);

// ADMIN: VIEW ALL CLAIMS
// ADMIN: VIEW ALL CLAIMS
app.get(
  "/api/admin/claims",
  ...adminOnly,
  async (req, res) => {
    try {
      const snapshot = await db
        .collection("claims")
        .get();

      const claims = await Promise.all(
        snapshot.docs.map(async (doc) => {
          const claim = serializeDocument(doc);

          if (!claim.customerName && claim.customerUid) {
            const userSnapshot = await db
              .collection("users")
              .doc(claim.customerUid)
              .get();

            const userData = userSnapshot.exists
              ? userSnapshot.data()
              : {};

            claim.customerName = await getCustomerName(
              claim.customerUid,
              userData
            );
          }

          return claim;
        })
      );

      claims.sort((a, b) =>
        String(b.createdAt || "").localeCompare(
          String(a.createdAt || "")
        )
      );

      return res.json({
        success: true,
        total: claims.length,
        claims
      });

    } catch (error) {
      console.error(
        "Admin claims error:",
        error.message
      );

      return res.status(500).json({
        success: false,
        message: "Unable to load claims."
      });
    }
  }
);
// -----------------------------------------------------------------------------
// API FALLBACK
// -----------------------------------------------------------------------------

app.use("/api", (req, res) => {
  res.status(404).json({
    success: false,
    message: "API endpoint not found."
  });
});

// -----------------------------------------------------------------------------
// START SERVER
// -----------------------------------------------------------------------------

app.listen(PORT, "0.0.0.0", () => {
  console.log(`PrimeShield backend running on port ${PORT}`);
});
