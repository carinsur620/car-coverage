import dotenv from "dotenv";
dotenv.config();

const PAYPAL_BASE_URL = process.env.PAYPAL_BASE_URL;

const PLAN_CONFIG = {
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

let cachedAccessToken = null;
let tokenExpiresAt = 0;

async function getPayPalAccessToken() {
  if (!PAYPAL_BASE_URL) {
    throw new Error("PAYPAL_BASE_URL is not configured.");
  }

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

async function paypalRequest(path, method = "GET", body = null, requestId = null) {
  const token = await getPayPalAccessToken();

  const headers = {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json"
  };

  if (requestId) {
    headers["PayPal-Request-Id"] = requestId;
  }

  const response = await fetch(`${PAYPAL_BASE_URL}${path}`, {
    method,
    headers,
    ...(body ? { body: JSON.stringify(body) } : {})
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      `PayPal API error (${response.status}): ${JSON.stringify(data)}`
    );
  }

  return data;
}

export async function initializePayPalPlans(db) {
  const configRef = db.collection("system").doc("paypal");
  const configSnapshot = await configRef.get();

  let config = configSnapshot.exists ? configSnapshot.data() : {};

  // Create the subscription product only once.
  if (!config.productId) {
    const product = await paypalRequest(
      "/v1/catalogs/products",
      "POST",
      {
        name: "PrimeShield Vehicle Protection",
        description: "Monthly vehicle protection plans",
        type: "SERVICE"
      },
      "primeshield-product-v1"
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

  // Create each recurring monthly billing plan.
  for (const [planCode, plan] of Object.entries(PLAN_CONFIG)) {
    if (config.plans?.[planCode]) {
      planIds[planCode] = config.plans[planCode];
      continue;
    }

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
      `primeshield-plan-${planCode.toLowerCase()}-v1`
    );

    if (!createdPlan.id) {
      throw new Error(`PayPal did not return the ${planCode} plan ID.`);
    }

    planIds[planCode] = createdPlan.id;

    await configRef.set({
      plans: {
        [planCode]: createdPlan.id
      },
      updatedAt: new Date()
    }, { merge: true });

    config.plans = {
      ...config.plans,
      [planCode]: createdPlan.id
    };
  }

  return {
    success: true,
    productId: config.productId,
    plans: planIds
  };
}

export async function verifyPayPalWebhook(headers, webhookEvent) {
  const verification = await paypalRequest(
    "/v1/notifications/verify-webhook-signature",
    "POST",
    {
      auth_algo: headers["paypal-auth-algo"],
      cert_url: headers["paypal-cert-url"],
      transmission_id: headers["paypal-transmission-id"],
      transmission_sig: headers["paypal-transmission-sig"],
      transmission_time: headers["paypal-transmission-time"],
      webhook_id: process.env.PAYPAL_WEBHOOK_ID,
      webhook_event: webhookEvent
    }
  );

  return verification.verification_status === "SUCCESS";
}

export { PLAN_CONFIG, paypalRequest };
