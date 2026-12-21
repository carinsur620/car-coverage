
import admin from "firebase-admin";
import { readFileSync } from "node:fs";

const serviceAccount = JSON.parse(
  readFileSync("./serviceAccountKey.json", "utf8")
);

if (serviceAccount.project_id !== "carinsurance-784eb") {
  throw new Error("Incorrect Firebase project.");
}

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount)
});

async function grantAdmin() {
  const email = "ccsolutions133@gmail.com";

  const user = await admin.auth().getUserByEmail(email);

  const existingClaims = user.customClaims || {};

  await admin.auth().setCustomUserClaims(user.uid, {
    ...existingClaims,
    admin: true
  });

  console.log("Administrator permission granted.");
  console.log("Email:", user.email);
  console.log("UID:", user.uid);
}

grantAdmin()
  .catch((error) => {
    console.error("Unable to grant administrator permission:", error.message);
    process.exitCode = 1;
  })
  .finally(async () => {
    await admin.app().delete();
  });
