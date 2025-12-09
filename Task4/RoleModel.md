## **Пояснения к ролевой модели:**

### **1. Привилегированные группы:**
- **cluster-admins** - SRE/DevOps (полный доступ к кластеру)
- **security-admins** - специалист по ИБ (доступ к секретам и аудит)
- **devops-team** - настройка инфраструктурных ресурсов

### **2. Группы по бизнес-доменам:**
Каждая функциональная команда работает в своём namespace:
- **sales-domain-team** - namespace "sales" (сервисы продаж)
- **hcs-domain-team** - namespace "hcs" (ЖКУ и умный доступ)
- **finance-domain-team** - namespace "finance" (финансовые сервисы)
- **data-domain-team** - namespace "data" (хранилище данных, BI)

### **3. Группы мониторинга:**
- **viewers-all** - просмотр всех namespace (руководство)
- **namespace-viewers** - просмотр shared namespace (бизнес-аналитики, менеджеры)

### **4. Ключевые особенности модели:**
1. **Изоляция по доменам** - каждая продуктовая команда работает только в своём namespace
2. **Привилегированный доступ к секретам** - только у security-admins
3. **Read-only доступ** для некритичных пользователей
4. **CI/CD доступ** - отдельная роль для автоматизированных систем
5. **Аварийный доступ** через cluster-admins в случае инцидентов

### **5. Соответствие организационной структуре:**
- **Функциональные команды** (разработчики, инженеры эксплуатации) - доступ к своим namespace
- **Операционные команды** (менеджеры) - read-only доступ для мониторинга
- **DevOps инженеры** - кросс-доменный доступ для настройки инфраструктуры
- **Специалист по ИБ** - привилегированный доступ для аудита безопасности

# Ролевая модель RBAC для Kubernetes кластера PropDevelopment

| Роль | Права роли | Группы пользователей |
|------|------------|----------------------|
| **cluster-admin** | - Полный доступ ко всем ресурсам кластера<br>- Создание/удаление namespace<br>- Управление узлами (Node)<br>- Доступ ко всем секретам (Secrets)<br>- Управление RBAC (ClusterRole, ClusterRoleBinding)<br>- Доступ к системным namespace (kube-system) | `cluster-admins` (Администраторы кластера/SRE) |
| **security-admin** | - Чтение всех секретов (get, list, watch Secrets)<br>- Аудит событий (get, list, watch Events)<br>- Проверка PodSecurityPolicy<br>- Доступ к журналам аутентификации<br>- Чтение NetworkPolicy<br>- Мониторинг PodSecurityContext | `security-admins` (Специалист по информационной безопасности) |
| **devops-engineer** | - Управление Ingress, StorageClass<br>- Настройка NetworkPolicy (create, update, delete)<br>- Управление PersistentVolume/PersistentVolumeClaim<br>- Мониторинг метрик (get, list Nodes, Metrics)<br>- Управление HorizontalPodAutoscaler<br>- Доступ к ConfigMaps в системных namespace | `devops-team` (DevOps инженеры, инженеры по эксплуатации) |
| **cluster-viewer** | - Чтение всех namespace (get, list, watch)<br>- Просмотр Pod, Deployment, StatefulSet, Service (get, list, watch)<br>- Чтение логов Pod (get, list logs)<br>- Просмотр ConfigMaps (без секретов)<br>- Мониторинг статуса ресурсов<br>- **Нет доступа к:** Secrets, изменению ресурсов, namespace kube-system | `viewers-all` (Руководители IT, архитекторы) |
| **namespace-admin** | - Полный доступ к ресурсам в своём namespace<br>- Управление Deployment, Service, ConfigMap<br>- Ограниченный доступ к Secrets (только чтение)<br>- Управление ServiceAccount в namespace<br>- Создание RoleBinding внутри namespace<br>- Управление Pod, ReplicaSet | `sales-domain-team` (Команда домена продаж)<br>`hcs-domain-team` (Команда домена ЖКУ)<br>`finance-domain-team` (Команда домена финансов)<br>`data-domain-team` (Команда домена данных) |
| **namespace-developer** | - Создание/обновление Deployment, Service, ConfigMap<br>- Чтение Secrets (только своего приложения)<br>- Управление Pod (restart, logs)<br>- Доступ к Job, CronJob<br>- **Нет доступа к:** RBAC, PersistentVolume, узлам, другим namespace | Разработчики функциональных команд |
| **namespace-viewer** | - Только чтение ресурсов в namespace<br>- Просмотр Pod статусов (get, list, watch)<br>- Чтение логов приложений<br>- Просмотр Service, Endpoints<br>- **Нет доступа к:** Secrets, изменению ресурсов, событиям кластера | `namespace-viewers` (Бизнес-аналитики, менеджеры операционных команд) |
| **ci-cd-bot** | - Развёртывание приложений (update Deployment, Service)<br>- Создание ConfigMap, Secrets (для своего приложения)<br>- Чтение статуса развёртывания<br>- Управление ImagePullSecrets<br>- **Только в конкретных namespace** | Сервисные аккаунты CI/CD систем (GitLab CI, Jenkins) |
| **emergency-access** | - Полный доступ ко всем namespace при активации<br>- Доступ ко всем Secrets<br>- Управление всеми ресурсами<br>- **Активируется только при инцидентах** через временный токен | `cluster-admins` (только в аварийных ситуациях) |

---

## **Дополнительные пояснения:**

### **Namespace распределение:**
- **sales** - Витрина продаж, client-* приложения
- **hcs** - Сервисы собственников, умный доступ, аварийный доступ
- **finance** - accountant-service-1, финансовый учёт
- **data** - Хранилище данных, BI, отчётность
- **shared** - Общие сервисы (auth-service-1, Active Directory интеграции)

### **Принципы назначения ролей:**
1. **Принцип наименьших привилегий** - минимальный необходимый доступ
2. **Изоляция по доменам** - команды работают только в своих namespace
3. **Разделение обязанностей** - разработчики ≠ администраторы
4. **Аудит безопасности** - отдельная роль для специалиста ИБ
5. **Аварийный доступ** - временные привилегии при инцидентах

