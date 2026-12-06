import { randomUUID, randomBytes } from "node:crypto";
import {
  paypalRequest,
  verifyPayPalWebhook,
  PLAN_CONFIG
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

    return callback(new Error("Origin not allowed by CORS"));
  }
}));

app.use(express.json({ limit: "100kb" }));

// Load Firebase credentials from Render Secret Files.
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

// Health check.
app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    service: "PrimeShield Backend",
    status: "running"
  });
});

// Verify Firebase customer authentication.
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

// Normalize registration codes.
function normalizeCode(value) {
  if (typeof value !== "string") return "";

  return value.trim().toUpperCase();
}

// Check whether a registration code exists, is unused,
// and has not expired.
async function checkRegistrationCode(code) {
  const codeRef = db.collection("registrationCodes").doc(code);
  const snapshot = await codeRef.get();

  if (!snapshot.exists) {
    return {
      valid: false,
      message: "Invalid registration code."
    };
  }

  const data = snapshot.data();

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

  if (!data.planCode || !data.planName || !data.planPrice) {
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

// Endpoint 1: Validate a registration code before account creation.
app.post("/api/registration/validate", async (req, res) => {
  try {
    const code = normalizeCode(req.body?.registrationCode);

    if (!code || code.length > 64) {
      return res.status(400).json({
        success: false,
        message: "Please enter a valid registration code."
      });
    }

    const result = await checkRegistrationCode(code);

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

// Endpoint 2: Create a customer profile and consume the code.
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
        !codeData.planPrice
      ) {
        return {
          success: false,
          status: 400,
          message: "This registration code is not configured correctly."
        };
      }

      // Consume the code and create the profile atomically.
      transaction.update(codeRef, {
        status: "used",
        usedBy: uid,
        usedByEmail: email,
        usedAt: admin.firestore.FieldValue.serverTimestamp()
      });

      transaction.set(userRef, {
        email,
        planCode: codeData.planCode,
        planName: codeData.planName,
        planPrice: codeData.planPrice,
        registrationCode: code,
        status: "waiting",
        blocked: false,
        createdAt: admin.firestore.FieldValue.serverTimestamp(),
        updatedAt: admin.firestore.FieldValue.serverTimestamp()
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

// Get authenticated customer's profile.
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

 // Create a PayPal monthly subscription.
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

    // Retrieve the PayPal plan IDs saved during setup.
    const configSnapshot = await db
      .collection("system")
      .doc("paypal")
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

    const pendingRef = db
      .collection("pendingPayments")
      .doc(customId);

    // Record the pending checkout before contacting PayPal.
    await pendingRef.set({
      customId,
      email,
      planCode,
      status: "created",
      createdAt: admin.firestore.FieldValue.serverTimestamp()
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
          return_url: "https://carinsur620.github.io/car-coverage/payment-success.html",
          cancel_url: "https://carinsur620.github.io/car-coverage/plans.html"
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
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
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

// Verify and process PayPal subscription payment webhooks.
app.post("/api/paypal/webhook", async (req, res) => {
  try {
    const event = req.body;

    if (!event?.id || !event?.event_type) {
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

    // We only issue registration codes after a completed payment.
    if (event.event_type !== "PAYMENT.SALE.COMPLETED") {
      return res.status(200).json({
        success: true,
        message: "Webhook received; no registration action required."
      });
    }

    const subscriptionId = event.resource?.billing_agreement_id;

    if (!subscriptionId) {
      console.error("Completed payment webhook has no subscription ID.");

      return res.status(200).json({
        success: true,
        message: "Payment event received without a subscription reference."
      });
    }

    // Retrieve the subscription directly from PayPal.
    const subscription = await paypalRequest(
      `/v1/billing/subscriptions/${encodeURIComponent(subscriptionId)}`
    );

    if (subscription.status !== "ACTIVE") {
      return res.status(200).json({
        success: true,
        message: "Subscription is not active."
      });
    }

    const customId = subscription.custom_id;

    if (!customId) {
      console.error("PayPal subscription has no matching custom ID.");

      return res.status(200).json({
        success: true,
        message: "Subscription reference is missing."
      });
    }

    const pendingRef = db.collection("pendingPayments").doc(customId);
    const eventRef = db.collection("processedPayPalEvents").doc(event.id);

    const pendingSnapshot = await pendingRef.get();

    if (!pendingSnapshot.exists) {
      console.error("No pending payment found for:", customId);

      return res.status(200).json({
        success: true,
        message: "No matching pending checkout was found."
      });
    }

    const pending = pendingSnapshot.data();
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

    const registrationCode = `PS-${randomBytes(6).toString("hex").toUpperCase()}`;
    const codeRef = db.collection("registrationCodes").doc(registrationCode);

    await db.runTransaction(async (transaction) => {
      const existingEvent = await transaction.get(eventRef);
      const currentPending = await transaction.get(pendingRef);
      const existingCode = await transaction.get(codeRef);

      if (existingEvent.exists) return;

      if (!currentPending.exists || existingCode.exists) {
        throw new Error("Payment state changed or registration code collision.");
      }

      const currentData = currentPending.data();

      if (
        currentData.status === "paid" ||
        currentData.subscriptionId !== subscriptionId
      ) {
        transaction.create(eventRef, {
          eventType: event.event_type,
          subscriptionId,
          receivedAt: admin.firestore.FieldValue.serverTimestamp(),
          status: "already_processed"
        });

        return;
      }

      transaction.create(codeRef, {
        status: "unused",
        planCode: pending.planCode,
        planName: plan.name,
        planPrice: Number(plan.price),
        email: pending.email,
        subscriptionId,
        paymentEventId: event.id,
        createdAt: admin.firestore.FieldValue.serverTimestamp()
      });

      transaction.update(pendingRef, {
        status: "paid",
        paymentEventId: event.id,
        registrationCode,
        paidAt: admin.firestore.FieldValue.serverTimestamp(),
        updatedAt: admin.firestore.FieldValue.serverTimestamp()
      });

      transaction.create(eventRef, {
        eventType: event.event_type,
        subscriptionId,
        registrationCode,
        receivedAt: admin.firestore.FieldValue.serverTimestamp(),
        status: "processed"
      });
    });

    console.log("PayPal completed-payment webhook processed:", event.id);

    return res.status(200).json({
      success: true,
      message: "Webhook processed."
    });
  } catch (error) {
    console.error("PayPal webhook processing error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Webhook processing failed."
    });
  }
});

// API fallback.
app.use("/api", (req, res) => {
  res.status(404).json({
    success: false,
    message: "API endpoint not found."
  });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`PrimeShield backend running on port ${PORT}`);
});
