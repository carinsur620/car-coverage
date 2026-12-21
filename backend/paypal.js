import dotenv from "dotenv";
dotenv.config();

// -----------------------------------------------------------------------------
// PAYPAL ENVIRONMENT CONFIGURATION
// -----------------------------------------------------------------------------

export const PAYPAL_ENV = (
  process.env.PAYPAL_ENV || "sandbox"
).trim().toLowerCase();

if (!["sandbox", "live"].includes(PAYPAL_ENV)) {
  throw new Error(
    'PAYPAL_ENV must be either "sandbox" or "live".'
  );
}

const EXPECTED_PAYPAL_BASE_URL =
  PAYPAL_ENV === "sandbox"
    ? "https://api-m.sandbox.paypal.com"
    : "https://api-m.paypal.com";

const PAYPAL_BASE_URL = (
  process.env.PAYPAL_BASE_URL || ""
).trim().replace(/\/+$/, "");

if (!PAYPAL_BASE_URL) {
  throw new Error("PAYPAL_BASE_URL is not configured.");
}

if (PAYPAL_BASE_URL !== EXPECTED_PAYPAL_BASE_URL) {
  throw new Error(
    `PayPal environment mismatch. PAYPAL_ENV is "${PAYPAL_ENV}", ` +
    `but PAYPAL_BASE_URL does not match that environment.`
  );
}

export const PAYPAL_CONFIG_DOC =
  PAYPAL_ENV === "sandbox"
    ? "paypal_sandbox"
    : "paypal_live";

// -----------------------------------------------------------------------------
// ENVIRONMENT-SPECIFIC PLAN CONFIGURATION
// -----------------------------------------------------------------------------

const SANDBOX_PLAN_CONFIG = {
  BASIC: {
    name: "PrimeShield Basic",
    description: "Basic vehicle protection plan",
    price: "250.00"
  },
  STANDARD: {
    name: "PrimeShield Standard",
    description: "Standard vehicle protection plan",
    price: "350.00"
  },
  PREMIUM: {
    name: "PrimeShield Premium",
    description: "Premium vehicle protection plan",
    price: "599.00"
  }
};

const LIVE_PLAN_CONFIG = {
  BASIC: {
    name: "PrimeShield Basic",
    description: "Basic vehicle protection plan",
    price: "219.00"
  },
  STANDARD: {
    name: "PrimeShield Standard",
    description: "Standard vehicle protection plan",
    price: "299.00"
  },
  PREMIUM: {
    name: "PrimeShield Premium",
    description: "Premium vehicle protection plan",
    price: "499.00"
  }
};

// The active environment determines which prices the backend uses.
// This also controls webhook payment validation in server.js.
export const PLAN_CONFIG =
  PAYPAL_ENV === "sandbox"
    ? SANDBOX_PLAN_CONFIG
    : LIVE_PLAN_CONFIG;

// -----------------------------------------------------------------------------
// ACCESS TOKEN MANAGEMENT
// -----------------------------------------------------------------------------

let cachedAccessToken = null;
let tokenExpiresAt = 0;

async function getPayPalAccessToken() {
  const clientId = process.env.PAYPAL_CLIENT_ID;
  const clientSecret = process.env.PAYPAL_CLIENT_SECRET;

  if (!clientId || !clientSecret) {
    throw new Error("PayPal credentials are missing.");
  }

  if (cachedAccessToken && Date.now() < tokenExpiresAt) {
    return cachedAccessToken;
  }

  const credentials = Buffer
    .from(`${clientId}:${clientSecret}`)
    .toString("base64");

  const response = await fetch(
    `${PAYPAL_BASE_URL}/v1/oauth2/token`,
    {
      method: "POST",
      headers: {
        Authorization: `Basic ${credentials}`,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: "grant_type=client_credentials"
    }
  );

  const data = await response.json();

  if (!response.ok) {
    throw new Error(
      `PayPal authentication failed: ${JSON.stringify(data)}`
    );
  }

  cachedAccessToken = data.access_token;
  tokenExpiresAt = Date.now() + (data.expires_in - 60) * 1000;

  return cachedAccessToken;
}

// -----------------------------------------------------------------------------
// PAYPAL API REQUESTS
// -----------------------------------------------------------------------------

async function paypalRequest(
  path,
  method = "GET",
  body = null,
  requestId = null
) {
  const token = await getPayPalAccessToken();

  const headers = {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json"
  };

  if (requestId) {
    headers["PayPal-Request-Id"] = requestId;
  }

  const response = await fetch(
    `${PAYPAL_BASE_URL}${path}`,
    {
      method,
      headers,
      ...(body ? { body: JSON.stringify(body) } : {})
    }
  );

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      `PayPal API error (${response.status}): ${JSON.stringify(data)}`
    );
  }

  return data;
}

// -----------------------------------------------------------------------------
// INITIALIZE PAYPAL PRODUCTS AND BILLING PLANS
// -----------------------------------------------------------------------------

export async function initializePayPalPlans(db) {
  const configRef = db
    .collection("system")
    .doc(PAYPAL_CONFIG_DOC);

  const configSnapshot = await configRef.get();

  let config = configSnapshot.exists
    ? configSnapshot.data()
    : {};

  // Create the subscription product only once per environment.
  if (!config.productId) {
    const product = await paypalRequest(
      "/v1/catalogs/products",
      "POST",
      {
        name: "PrimeShield Vehicle Protection",
        description: "Monthly vehicle protection plans",
        type: "SERVICE"
      },
      `primeshield-${PAYPAL_ENV}-product-v1`
    );

    if (!product.id) {
      throw new Error("PayPal did not return a product ID.");
    }

    config.productId = product.id;

    await configRef.set({
      productId: product.id,
      updatedAt: new Date()
    }, { merge: true });
  }

  const planIds = {};

  // Create or reuse each recurring monthly billing plan.
  for (const [planCode, plan] of Object.entries(PLAN_CONFIG)) {
    const existingPlanId = config.plans?.[planCode];
    const existingPrice = config.planPrices?.[planCode];

    // Sandbox keeps its existing plans exactly as they are.
    if (
      PAYPAL_ENV === "sandbox" &&
      existingPlanId
    ) {
      planIds[planCode] = existingPlanId;
      continue;
    }

    // Live reuses a plan only when its saved price matches the new price.
    if (
      PAYPAL_ENV === "live" &&
      existingPlanId &&
      existingPrice === plan.price
    ) {
      planIds[planCode] = existingPlanId;
      continue;
    }

    // The price is part of the request ID version so a changed Live
    // price can create a new PayPal plan instead of reusing an old one.
    const priceVersion = plan.price.replace(".", "");

    const createdPlan = await paypalRequest(
      "/v1/billing/plans",
      "POST",
      {
        product_id: config.productId,
        name: plan.name,
        description: plan.description,
        status: "ACTIVE",
        billing_cycles: [
          {
            frequency: {
              interval_unit: "MONTH",
              interval_count: 1
            },
            tenure_type: "REGULAR",
            sequence: 1,
            total_cycles: 0,
            pricing_scheme: {
              fixed_price: {
                value: plan.price,
                currency_code: "USD"
              }
            }
          }
        ],
        payment_preferences: {
          auto_bill_outstanding: true,
          payment_failure_threshold: 2
        }
      },
      `primeshield-${PAYPAL_ENV}-plan-${planCode.toLowerCase()}-${priceVersion}`
    );

    if (!createdPlan.id) {
      throw new Error(
        `PayPal did not return the ${planCode} plan ID.`
      );
    }

    planIds[planCode] = createdPlan.id;

    config.plans = {
      ...config.plans,
      [planCode]: createdPlan.id
    };

    config.planPrices = {
      ...config.planPrices,
      [planCode]: plan.price
    };

    await configRef.set({
      plans: config.plans,
      planPrices: config.planPrices,
      updatedAt: new Date()
    }, { merge: true });
  }

  return {
    success: true,
    environment: PAYPAL_ENV,
    configDocument: PAYPAL_CONFIG_DOC,
    productId: config.productId,
    plans: planIds,
    prices: Object.fromEntries(
      Object.entries(PLAN_CONFIG).map(([code, plan]) => [
        code,
        plan.price
      ])
    )
  };
}

// -----------------------------------------------------------------------------
// PAYPAL WEBHOOK VERIFICATION
// -----------------------------------------------------------------------------

export async function verifyPayPalWebhook(headers, webhookEvent) {
 const webhookId =
  PAYPAL_ENV === "sandbox"
    ? process.env.PAYPAL_SANDBOX_WEBHOOK_ID
    : process.env.PAYPAL_LIVE_WEBHOOK_ID;

  if (!webhookId) {
    throw new Error(
      `PAYPAL_WEBHOOK_ID is not configured for ${PAYPAL_ENV}.`
    );
  }

  const verification = await paypalRequest(
    "/v1/notifications/verify-webhook-signature",
    "POST",
    {
      auth_algo: headers["paypal-auth-algo"],
      cert_url: headers["paypal-cert-url"],
      transmission_id: headers["paypal-transmission-id"],
      transmission_sig: headers["paypal-transmission-sig"],
      transmission_time: headers["paypal-transmission-time"],
      webhook_id: webhookId,
      webhook_event: webhookEvent
    }
  );

  return verification.verification_status === "SUCCESS";
}

// -----------------------------------------------------------------------------
// PAYPAL CONNECTION TEST
// -----------------------------------------------------------------------------

export async function testPayPalConnection() {
  const token = await getPayPalAccessToken();

  return {
    success: true,
    environment: PAYPAL_ENV,
    baseUrl: PAYPAL_BASE_URL,
    configDocument: PAYPAL_CONFIG_DOC,
    authenticated: Boolean(token)
  };
}

// -----------------------------------------------------------------------------
// EXPORTS
// -----------------------------------------------------------------------------

export {
  paypalRequest
};