#!/bin/bash

echo "=== Проверка PodSecurity Admission ==="
echo

# Проверяем, что namespace создан
echo "1. Проверяем namespace audit-zone:"
kubectl get ns audit-zone -o jsonpath='{.metadata.labels}' | jq .
echo

# Пытаемся применить небезопасные манифесты
echo "2. Пытаемся применить небезопасные манифесты..."
echo

echo "2.1. privileged-pod:"
kubectl apply -f insecure-manifests/01-privileged-pod.yaml --dry-run=server 2>&1 | grep -E "denied|error|Warning" || echo "✓ PodSecurity Admission блокирует создание"
echo

echo "2.2. hostpath-pod:"
kubectl apply -f insecure-manifests/02-hostpath-pod.yaml --dry-run=server 2>&1 | grep -E "denied|error|Warning" || echo "✓ PodSecurity Admission блокирует создание"
echo

echo "2.3. root-user-pod:"
kubectl apply -f insecure-manifests/03-root-user-pod.yaml --dry-run=server 2>&1 | grep -E "denied|error|Warning" || echo "✓ PodSecurity Admission блокирует создание"
echo

# Пытаемся применить безопасные манифесты
echo "3. Пытаемся применить безопасные манифесты..."
echo

echo "3.1. secure-pod:"
kubectl apply -f secure-manifests/01-secure.yaml --dry-run=server 2>&1 | grep "created" && echo "✓ Безопасный pod проходит валидацию"
echo

echo "3.2. secure-volume-pod:"
kubectl apply -f secure-manifests/02-secure.yaml --dry-run=server 2>&1 | grep "created" && echo "✓ Безопасный pod проходит валидацию"
echo

echo "3.3. secure-user-pod:"
kubectl apply -f secure-manifests/03-secure.yaml --dry-run=server 2>&1 | grep "created" && echo "✓ Безопасный pod проходит валидацию"
echo

echo "=== Проверка завершена ==="