
import dotenv from "dotenv";
import { paypalRequest } from "./paypal.js";

dotenv.config();

const subscriptionId = "I-D016650RL3EL";

async function main() {
  const subscription = await paypalRequest(
    `/v1/billing/subscriptions/${subscriptionId}`
  );

  console.log("Current subscription status:", subscription.status);

  if (subscription.status === "CANCELLED") {
    console.log("Subscription is already cancelled.");
    return;
  }

  await paypalRequest(
    `/v1/billing/subscriptions/${subscriptionId}/cancel`,
    "POST",
    {
      reason: "PrimeShield integration test completed."
    }
  );

  console.log("Cancellation request submitted successfully.");
}

main().catch((error) => {
  console.error("Cancellation failed:", error.message);
  process.exitCode = 1;
});
