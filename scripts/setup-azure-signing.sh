#!/bin/bash
# Setup Azure Trusted Signing for WCF Client MSI/EXE signing.
# Run this interactively — it requires browser-based Azure login.
#
# Prerequisites: Azure CLI and an authenticated GitHub CLI (`gh auth login`).
# Cost: ~$10/month (Basic SKU)
#
# Usage: bash scripts/setup-azure-signing.sh
set -euo pipefail

for tool in az gh python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "error: $tool is required" >&2
    exit 1
  }
done
gh auth status >/dev/null 2>&1 || {
  echo "error: authenticate GitHub CLI with 'gh auth login' first" >&2
  exit 1
}

# ── Configuration ──────────────────────────────────────────────────────
RESOURCE_GROUP="wcf-signing"
LOCATION="westus2"                          # Must match signing endpoint region
SIGNING_ACCOUNT="wcf-trusted-signing"       # Unique name for your account
CERT_PROFILE="wcf-public"                   # Certificate profile name
SP_NAME="wcf-github-actions"               # Service principal for CI/CD

# Signing endpoint — must match LOCATION above.
# Options: https://wus2.codesigning.azure.net (West US 2)
#          https://eus2.codesigning.azure.net (East US 2)
#          https://neu.codesigning.azure.net  (North Europe)
#          https://weu.codesigning.azure.net  (West Europe)
SIGNING_ENDPOINT="https://wus2.codesigning.azure.net"

echo "=== Azure Trusted Signing Setup ==="
echo ""
echo "This script will:"
echo "  1. Log you into Azure"
echo "  2. Register the CodeSigning resource provider"
echo "  3. Create a resource group and Trusted Signing account"
echo "  4. Start identity validation (requires ID photo upload in portal)"
echo "  5. Create a service principal for GitHub Actions"
echo ""
echo "Region: $LOCATION"
echo "Signing endpoint: $SIGNING_ENDPOINT"
echo ""
read -r -p "Press Enter to continue (or Ctrl+C to abort)..."

# ── Step 1: Azure Login ───────────────────────────────────────────────
echo ""
echo ">>> Step 1: Logging into Azure..."
az login --use-device-code
echo ""

SUBSCRIPTION_ID=$(az account show --query id -o tsv)
TENANT_ID=$(az account show --query tenantId -o tsv)
echo "Subscription: $SUBSCRIPTION_ID"
echo "Tenant: $TENANT_ID"
echo ""

# ── Step 2: Register Resource Provider ────────────────────────────────
echo ">>> Step 2: Registering Microsoft.CodeSigning provider..."
az provider register --namespace Microsoft.CodeSigning --wait
echo "Provider registered."
echo ""

# ── Step 3: Create Resource Group ─────────────────────────────────────
echo ">>> Step 3: Creating resource group '$RESOURCE_GROUP'..."
az group create --name "$RESOURCE_GROUP" --location "$LOCATION" -o none
echo "Resource group created."
echo ""

# ── Step 4: Create Trusted Signing Account ────────────────────────────
echo ">>> Step 4: Creating Trusted Signing account '$SIGNING_ACCOUNT'..."
az resource create \
  --resource-group "$RESOURCE_GROUP" \
  --resource-type "Microsoft.CodeSigning/codeSigningAccounts" \
  --name "$SIGNING_ACCOUNT" \
  --location "$LOCATION" \
  --properties '{"sku": {"name": "Basic"}}' \
  -o none
echo "Trusted Signing account created (Basic SKU, ~\$10/month)."
echo ""

# ── Step 5: Identity Validation ───────────────────────────────────────
echo ">>> Step 5: Identity Validation"
echo ""
echo "  *** THIS STEP REQUIRES THE AZURE PORTAL ***"
echo ""
echo "  1. Open: https://portal.azure.com"
echo "  2. Search 'Trusted Signing Accounts' → click '$SIGNING_ACCOUNT'"
echo "  3. Go to 'Identity validation' in the left menu"
echo "  4. Click '+ New' → choose 'Individual'"
echo "  5. Upload a photo of your government ID (passport or driver's license)"
echo "  6. Enter your legal name EXACTLY as it appears on the ID"
echo "  7. Submit — approval takes 1-3 business days"
echo ""
echo "  After approval, run this script again with --create-profile"
echo "  to create the certificate profile."
echo ""
read -r -p "Press Enter after you've started the identity validation..."

# ── Step 6: Create Service Principal ──────────────────────────────────
echo ""
echo ">>> Step 6: Creating service principal '$SP_NAME'..."
SCOPE="/subscriptions/$SUBSCRIPTION_ID/resourceGroups/$RESOURCE_GROUP/providers/Microsoft.CodeSigning/codeSigningAccounts/$SIGNING_ACCOUNT"

SP_OUTPUT=$(az ad sp create-for-rbac \
  --name "$SP_NAME" \
  --role "Trusted Signing Certificate Profile Signer" \
  --scopes "$SCOPE" \
  --json-auth 2>/dev/null || true)

if [ -z "$SP_OUTPUT" ]; then
  echo "Service principal may already exist. Trying to get credentials..."
  CLIENT_ID=$(az ad sp list --display-name "$SP_NAME" --query '[0].appId' -o tsv)
  echo "Existing SP client ID: $CLIENT_ID"
  echo "You may need to create a new client secret in the Azure portal."
else
  echo "Service principal created."
fi

# ── Step 7: Store GitHub Secrets ──────────────────────────────────────
echo ""
echo "============================================"
echo "  Storing signing credentials in GitHub Actions secrets"
echo "============================================"
echo ""

if [ -n "$SP_OUTPUT" ]; then
  CLIENT_ID=$(echo "$SP_OUTPUT" | python3 -c "import sys,json; print(json.load(sys.stdin)['clientId'])")
  CLIENT_SECRET=$(echo "$SP_OUTPUT" | python3 -c "import sys,json; print(json.load(sys.stdin)['clientSecret'])")
  printf '%s' "$TENANT_ID" | gh secret set AZURE_TENANT_ID
  printf '%s' "$CLIENT_ID" | gh secret set AZURE_CLIENT_ID
  printf '%s' "$CLIENT_SECRET" | gh secret set AZURE_CLIENT_SECRET
  unset CLIENT_SECRET SP_OUTPUT
  echo "  Azure tenant, client ID, and client secret stored without printing values."
else
  printf '%s' "$TENANT_ID" | gh secret set AZURE_TENANT_ID
  printf '%s' "$CLIENT_ID" | gh secret set AZURE_CLIENT_ID
  echo "  No new client secret was created. Create/rotate one in Azure, then run:" >&2
  echo "    gh secret set AZURE_CLIENT_SECRET" >&2
fi

gh variable set AZURE_SIGNING_ENABLED --body true
gh variable set AZURE_SIGNING_ENDPOINT --body "$SIGNING_ENDPOINT"
gh variable set AZURE_SIGNING_ACCOUNT --body "$SIGNING_ACCOUNT"
gh variable set AZURE_SIGNING_PROFILE --body "$CERT_PROFILE"
echo "  Azure signing repository variables stored."
echo "  RELEASE_PUBLISH_ENABLED remains unset until every platform artifact is signed."
echo ""

# ── Step 8: Create Certificate Profile (after identity approval) ──────
echo "============================================"
echo "  AFTER identity validation is approved:"
echo "============================================"
echo ""
echo "  Run this to create the certificate profile:"
echo ""
echo "  az resource create \\"
echo "    --resource-group $RESOURCE_GROUP \\"
echo "    --resource-type 'Microsoft.CodeSigning/codeSigningAccounts/certificateProfiles' \\"
echo "    --name '$SIGNING_ACCOUNT/$CERT_PROFILE' \\"
echo "    --location $LOCATION \\"
echo "    --properties '{\"profileType\": \"PublicTrust\", \"identityValidationId\": \"YOUR_IDENTITY_ID\"}'"
echo ""
echo "  Find YOUR_IDENTITY_ID in the portal:"
echo "  Trusted Signing Account → Identity validation → click your approved identity → copy the ID"
echo ""
echo "Done! Once identity is approved and profile created, tag a release to test signing."
