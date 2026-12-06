
import dotenv from "dotenv";
import admin from "firebase-admin";
import { readFileSync } from "node:fs";
import { initializePayPalPlans } from "./paypal.js";

dotenv.config();

async function main() {
  const credentialsPath =
    process.env.FIREBASE_SERVICE_ACCOUNT_FILE ||
    "./serviceAccountKey.json";

  const serviceAccount = JSON.parse(
    readFileSync(credentialsPath, "utf8")
  );

  if (serviceAccount.project_id !== "carinsurance-784eb") {
    throw new Error("Incorrect Firebase project.");
  }

  if (!admin.apps.length) {
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount)
    });
  }

  const db = admin.firestore();

  console.log("Initializing PrimeShield PayPal plans...");

  const result = await initializePayPalPlans(db);

  console.log("\nPayPal setup completed:");
  console.log("Product ID:", result.productId);
  console.log("Basic Plan ID:", result.plans.BASIC);
  console.log("Standard Plan ID:", result.plans.STANDARD);
  console.log("Premium Plan ID:", result.plans.PREMIUM);
}

main().catch((error) => {
  console.error("PayPal setup failed:", error.message);
  process.exitCode = 1;
});
