#!/bin/bash

# Создание namespace для бизнес-доменов
kubectl create namespace sales
kubectl create namespace hcs
kubectl create namespace finance
kubectl create namespace data
kubectl create namespace shared

# Создание меток для namespace (опционально)
kubectl label namespace sales domain=sales
kubectl label namespace hcs domain=hcs
kubectl label namespace finance domain=finance
kubectl label namespace data domain=data
kubectl label namespace shared domain=shared

kubectl apply -f users.yaml -f roles.yaml -f bindings.yaml