# start
minikube start --cni=cilium

# Создание NameSpece
kubectl create namespace test-namespace

# Создание сервисов
kubectl run front-end-app --image=nginx --labels role=front-end --expose --port 80 -n test-namespace
kubectl run back-end-api-app --image=nginx --labels role=back-end-api --expose --port 80 -n test-namespace
kubectl run admin-front-end-app --image=nginx --labels role=admin-front-end --expose --port 80 -n test-namespace
kubectl run admin-back-end-api-app --image=nginx --labels role=admin-back-end-api --expose --port 80 -n test-namespace


# Примененение политики
kubectl apply -f non-admin-api-allow.yaml

# Проверка политик
kubectl get networkpolicies -n test-namespace

# OK
## Outside pod
kubectl run test-front-to-back --rm -i -t --image=alpine --labels role=front-end -n test-namespace -- sh
### Inside pod
	wget -qO- --timeout=2 http://back-end-api-app

## Outside pod
kubectl run test-admin-to-adminback --rm -i -t --image=alpine --labels role=admin-front-end -n test-namespace -- sh
### Inside pod
	wget -qO- --timeout=2 http://admin-back-end-api-app
	
# NOK

## Outside pod
kubectl run test-front-to-adminback --rm -i -t --image=alpine --labels role=front-end -n test-namespace -- sh
## I#nside pod
	wget -qO- --timeout=2 http://admin-back-end-api-app
## Outside pod
kubectl run test-admin-to-back --rm -i -t --image=alpine --labels role=admin-front-end -n test-namespace -- sh
### Inside pod
	wget -qO- --timeout=2 http://back-end-api-app