#!/usr/bin/env pwsh

Write-Host "=== Gatekeeper Check ===" -ForegroundColor Cyan
Write-Host ""

# Check Gatekeeper installation
Write-Host "1. Checking Gatekeeper installation:" -ForegroundColor Yellow
try {
    kubectl get pods -n gatekeeper-system 2>$null
} catch {
    Write-Host "Gatekeeper is not installed" -ForegroundColor Red
}
Write-Host ""

# Check ConstraintTemplates
Write-Host "2. Checking ConstraintTemplates:" -ForegroundColor Yellow
try {
    kubectl get constrainttemplates 2>$null
} catch {
    Write-Host "ConstraintTemplates not found" -ForegroundColor Red
}
Write-Host ""

# Check Constraints
Write-Host "3. Checking Constraints:" -ForegroundColor Yellow
try {
    kubectl get constraints 2>$null
} catch {
    Write-Host "Constraints not found" -ForegroundColor Red
}
Write-Host ""

# Check audit
Write-Host "4. Checking audit events:" -ForegroundColor Yellow
Write-Host "4.1. Getting latest events in gatekeeper-system:" -ForegroundColor Yellow
try {
    $events = kubectl get events -n gatekeeper-system --sort-by='.lastTimestamp' 2>$null
    if ($events) {
        $events | Select-Object -Last 5
    } else {
        Write-Host "Events not found" -ForegroundColor Red
    }
} catch {
    Write-Host "Events not found" -ForegroundColor Red
}
Write-Host ""

Write-Host "=== PodSecurity Configuration Check ===" -ForegroundColor Cyan
Write-Host ""

# Check namespace labels
Write-Host "5. Checking namespace security labels:" -ForegroundColor Yellow
$labelsJson = kubectl get ns gatekeeper-system -o jsonpath='{.metadata.labels}' 2>$null
if ($labelsJson) {
    try {
        $labels = $labelsJson | ConvertFrom-Json -AsHashtable
        $requiredLabels = @(
            'pod-security.kubernetes.io/enforce',
            'pod-security.kubernetes.io/audit',
            'pod-security.kubernetes.io/warn'
        )
        
        foreach ($label in $requiredLabels) {
            if ($labels.ContainsKey($label)) {
                Write-Host " $($label): $($labels[$label])" -ForegroundColor Green
            } else {
                Write-Host " $($label): missing" -ForegroundColor Red
            }
        }
    } catch {
        Write-Host "Failed to parse labels" -ForegroundColor Red
    }
} else {
    Write-Host "Failed to get namespace labels" -ForegroundColor Red
}
Write-Host ""

Write-Host "=== Testing Constraints ===" -ForegroundColor Cyan
Write-Host ""

# Function for testing constraints
function Test-Constraint {
    param(
        [string]$File,
        [string]$Description
    )
    
    Write-Host "Testing: $Description" -ForegroundColor Yellow
    Write-Host "File: $File" -ForegroundColor Gray
    
    $output = kubectl apply -f $File --dry-run=server 2>&1 | Out-String
    
    if ($output -match "denied") {
        Write-Host " Constraint working: pod rejected" -ForegroundColor Green
    } elseif ($output -match "error") {
        Write-Host " Constraint working: validation error" -ForegroundColor Green
    } else {
        Write-Host " Constraint not working" -ForegroundColor Red
    }
    Write-Host ""
}

# Test each constraint
Test-Constraint -File "insecure-manifests/01-privileged-pod.yaml" -Description "privileged containers"
Test-Constraint -File "insecure-manifests/02-hostpath-pod.yaml" -Description "hostPath volumes"
Test-Constraint -File "insecure-manifests/03-root-user-pod.yaml" -Description "root user execution"

Test-Constraint -File "secure-manifests/01-secure.yaml" -Description "privileged containers"
Test-Constraint -File "secure-manifests/02-secure.yaml" -Description "hostPath volumes"
Test-Constraint -File "secure-manifests/03-secure.yaml" -Description "root user execution"

Write-Host " Check completed " -ForegroundColor Cyan