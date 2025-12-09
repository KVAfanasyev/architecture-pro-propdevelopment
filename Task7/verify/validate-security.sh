#!/bin/bash

echo "=== Проверка Gatekeeper ==="
echo

# Проверяем установку Gatekeeper
echo "1. Проверяем установку Gatekeeper:"
kubectl get pods -n gatekeeper-system 2>/dev/null || echo "Gatekeeper не установлен"
echo

# Проверяем ConstraintTemplates
echo "2. Проверяем ConstraintTemplates:"
kubectl get constrainttemplates 2>/dev/null || echo "ConstraintTemplates не найдены"
echo

# Проверяем Constraints
echo "3. Проверяем Constraints:"
kubectl get constraints 2>/dev/null || echo "Constraints не найдены"
echo

# Проверяем аудит
echo "4. Проверяем аудитные события:"
echo "4.1. Получаем последние события в audit-zone:"
kubectl get events -n audit-zone --sort-by='.lastTimestamp' 2>/dev/null | tail -5 || echo "События не найдены"
echo

echo "=== Проверка конфигурации PodSecurity ==="
echo

# Проверяем метки namespace
echo "5. Проверяем метки безопасности namespace:"
kubectl get ns audit-zone -o jsonpath='{.metadata.labels}' | python3 -c "
import json, sys
labels = json.load(sys.stdin)
required_labels = [
    'pod-security.kubernetes.io/enforce',
    'pod-security.kubernetes.io/audit',
    'pod-security.kubernetes.io/warn'
]
for label in required_labels:
    if label in labels:
        print(f'✓ {label}: {labels[label]}')
    else:
        print(f'✗ {label}: отсутствует')
"
echo

echo "=== Тестирование ограничений ==="
echo

# Функция для тестирования ограничений
test_constraint() {
    local file=$1
    local description=$2
    
    echo "Тестирование: $description"
    echo "Файл: $file"
    
    if kubectl apply -f "$file" --dry-run=server 2>&1 | grep -q "denied"; then
        echo "✓ Ограничение работает: pod отклонен"
    elif kubectl apply -f "$file" --dry-run=server 2>&1 | grep -q "error"; then
        echo "✓ Ограничение работает: ошибка валидации"
    else
        echo "✗ Ограничение не сработало"
    fi
    echo
}

# Тестируем каждое ограничение
test_constraint "insecure-manifests/01-privileged-pod.yaml" "privileged containers"
test_constraint "insecure-manifests/02-hostpath-pod.yaml" "hostPath volumes"
test_constraint "insecure-manifests/03-root-user-pod.yaml" "root user execution"

echo "=== Проверка завершена ==="