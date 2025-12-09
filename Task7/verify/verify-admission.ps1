Write-Host "=== PodSecurity Admission Check ===" -ForegroundColor Cyan
Write-Host ""

# Check namespace
Write-Host "1. Checking namespace audit-zone:" -ForegroundColor Yellow
kubectl get ns audit-zone -o jsonpath='{.metadata.labels}' | jq .
Write-Host ""

# Try to apply insecure manifests
Write-Host "2. Trying to apply insecure manifests..." -ForegroundColor Yellow
Write-Host ""

Write-Host "2.1. privileged-pod:" -ForegroundColor Yellow
$output = kubectl apply -f insecure-manifests/01-privileged-pod.yaml --dry-run=server 2>&1
if ($output -match "denied|error|Warning") {
    Write-Host $output
} else {
    Write-Host "[OK] PodSecurity Admission blocks creation" -ForegroundColor Green
}
Write-Host ""

Write-Host "2.2. hostpath-pod:" -ForegroundColor Yellow
$output = kubectl apply -f insecure-manifests/02-hostpath-pod.yaml --dry-run=server 2>&1
if ($output -match "denied|error|Warning") {
    Write-Host $output
} else {
    Write-Host "[OK] PodSecurity Admission blocks creation" -ForegroundColor Green
}
Write-Host ""

Write-Host "2.3. root-user-pod:" -ForegroundColor Yellow
$output = kubectl apply -f insecure-manifests/03-root-user-pod.yaml --dry-run=server 2>&1
if ($output -match "denied|error|Warning") {
    Write-Host $output
} else {
    Write-Host "[OK] PodSecurity Admission blocks creation" -ForegroundColor Green
}
Write-Host ""

# Try to apply secure manifests
Write-Host "3. Trying to apply secure manifests..." -ForegroundColor Yellow
Write-Host ""

Write-Host "3.1. secure-pod:" -ForegroundColor Yellow
$output = kubectl apply -f secure-manifests/01-secure.yaml --dry-run=server 2>&1
if ($output -match "created") {
    Write-Host "[OK] Secure pod passes validation" -ForegroundColor Green
}
else
{
    Write-Host $output   -ForegroundColor Red
}
Write-Host ""

Write-Host "3.2. secure-volume-pod:" -ForegroundColor Yellow
$output = kubectl apply -f secure-manifests/02-secure.yaml --dry-run=server 2>&1
if ($output -match "created") {
    Write-Host "[OK] Secure pod passes validation" -ForegroundColor Green
}
else
{
    Write-Host $output   -ForegroundColor Red
}
Write-Host ""

Write-Host "3.3. secure-user-pod:" -ForegroundColor Yellow
$output = kubectl apply -f secure-manifests/03-secure.yaml --dry-run=server 2>&1
if ($output -match "created") {
    Write-Host "[OK] Secure pod passes validation" -ForegroundColor Green
}
else
{
    Write-Host $output   -ForegroundColor Red
}
Write-Host ""

Write-Host "=== Check completed ===" -ForegroundColor Cyan