#!/usr/bin/env bash
set -euo pipefail

PROJECT_ID="${GCP_PROJECT_ID:-concise-metrics-485907-q1}"
REGION="${GCP_REGION:-us-central1}"
SERVICE_NAME="${SERVICE_NAME:-compliance-auditor}"
SERVICE_ACCOUNT_ID="${SERVICE_ACCOUNT_ID:-compliance-auditor-sa}"
IMAGE="gcr.io/${PROJECT_ID}/${SERVICE_NAME}:latest"

echo "Authenticating with GCP..."
gcloud auth login --brief
gcloud config set project "${PROJECT_ID}"

echo "Enabling required APIs..."
gcloud services enable \
  aiplatform.googleapis.com \
  bigquery.googleapis.com \
  cloudbuild.googleapis.com \
  firestore.googleapis.com \
  iam.googleapis.com \
  logging.googleapis.com \
  run.googleapis.com \
  secretmanager.googleapis.com \
  storage.googleapis.com

echo "Building and pushing ${IMAGE}..."
gcloud builds submit --tag "${IMAGE}" .

echo "Applying Terraform infrastructure..."
terraform -chdir=terraform init
terraform -chdir=terraform apply -auto-approve \
  -var="project_id=${PROJECT_ID}" \
  -var="region=${REGION}" \
  -var="service_name=${SERVICE_NAME}" \
  -var="service_account_id=${SERVICE_ACCOUNT_ID}" \
  -var="image=${IMAGE}"

echo "Deploying Cloud Run revision..."
gcloud run deploy "${SERVICE_NAME}" \
  --image "${IMAGE}" \
  --region "${REGION}" \
  --platform managed \
  --service-account "${SERVICE_ACCOUNT_ID}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --memory 2Gi \
  --cpu 2 \
  --max-instances 10 \
  --min-instances 1 \
  --port 8080 \
  --no-allow-unauthenticated \
  --ingress internal-and-cloud-load-balancing \
  --set-env-vars "GCP_PROJECT_ID=${PROJECT_ID},GCP_REGION=${REGION},VERTEX_AI_MODEL=gemini-1.5-pro,LANGCHAIN_TRACING_V2=true,LANGCHAIN_PROJECT=compliance-auditor,ENVIRONMENT=production"

SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region "${REGION}" --format='value(status.url)')"
echo "Deployment complete."
echo "Cloud Run URL: ${SERVICE_URL}"
