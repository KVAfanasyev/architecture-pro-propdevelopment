minikube delete

minikube start --extra-config=apiserver.v=5 `
--extra-config=kubeadm.ignore-preflight-errors=Swap `
--mount-string="C:\task6\audit\audit-policy.yaml:/etc/ssl/certs/audit-policy.yaml" `
--mount `
--extra-config=apiserver.audit-policy-file=/etc/ssl/certs/audit-policy.yaml `
--extra-config=apiserver.audit-log-path=- 



