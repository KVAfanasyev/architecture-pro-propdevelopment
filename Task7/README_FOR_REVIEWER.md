# Аудит и обеспечение соответствия политике безопасности контейнеров

## Описание задачи
Создание системы аудита и контроля безопасности для контейнеров в Kubernetes-кластере с использованием PodSecurity Admission и OPA Gatekeeper.

## Предварительные требования
- Minikube установлен и запущен
- kubectl настроен для работы с кластером
- Helm (для установки Gatekeeper)

## Установка и настройка

### Запуск Minikube с поддержкой аудита
```powershell
minikube delete

$currentDir = Get-Location
$auditPolicyPath = "$currentDir\audit-policy.yaml"

minikube start --extra-config=apiserver.v=5 `
--extra-config=kubeadm.ignore-preflight-errors=Swap `
--mount-string="${auditPolicyPath}:/etc/ssl/certs/audit-policy.yaml" `
--mount `
--extra-config=apiserver.audit-policy-file=/etc/ssl/certs/audit-policy.yaml `
--extra-config=apiserver.audit-log-path=-
```

### Создание namespace с политикой безопасности PodSecurity
```powershell
kubectl apply -f 01-create-namespace.yaml
```

### Проверка PodSecurity Admission
```powershell
. ./verify/verify-admission.ps1
```

## Настройка Gatekeeper

### Запуск Minikube с включенными веб-хуками
```powershell
minikube delete
minikube start --extra-config=apiserver.enable-admission-plugins="ValidatingAdmissionWebhook,MutatingAdmissionWebhook"

# Проверка запуска
minikube status
```

### Установка Gatekeeper через Helm
```powershell
# Установка Helm (на Windows через Chocolatey)
choco install kubernetes-helm

# Добавление репозитория Gatekeeper
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts

# Обновление репозиториев
helm repo update

# Проверка доступных репозиториев
helm repo list

# Установка Gatekeeper
helm install gatekeeper gatekeeper/gatekeeper --namespace gatekeeper-system --create-namespace

# Проверка запуска подов
kubectl get pods -n gatekeeper-system --watch
```

### Применение Constraint Templates
```powershell
# Применение всех Constraint Templates
kubectl apply -f gatekeeper/constraint-templates/

# Проверка созданных CRDs
kubectl get crd -l gatekeeper.sh/system=yes

# Проверка статуса Constraint Templates
kubectl get constrainttemplates
```

### Применение ограничений (Constraints)
```powershell
kubectl apply -f gatekeeper/constraints

kubectl get constraints
```

### Проверка работы Gatekeeper
```powershell
. ./verify/validate-security.ps1
```

## Полная проверка Gatekeeper (скрипт целиком)
```powershell
minikube delete
minikube start --extra-config=apiserver.enable-admission-plugins="ValidatingAdmissionWebhook,MutatingAdmissionWebhook"

# Проверка запуска
minikube status

# Установка Helm
choco install kubernetes-helm

# Настройка репозитория и установка Gatekeeper
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts
helm repo update
helm repo list
helm install gatekeeper gatekeeper/gatekeeper --namespace gatekeeper-system --create-namespace

# Проверка состояния подов
kubectl get pods -n gatekeeper-system

# Применение Constraint Templates
kubectl apply -f gatekeeper/constraint-templates/
kubectl get crd -l gatekeeper.sh/system=yes
kubectl get constrainttemplates

# Применение ограничений
kubectl apply -f gatekeeper/constraints
kubectl get constraints

# Создание namespace и проверка
kubectl apply -f 01-create-namespace.yaml
. ./verify/validate-security.ps1
```
