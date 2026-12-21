#!/usr/bin/env bash
set -euo pipefail
stage=${1:?Usage: bash run-stage.sh first|resume NODE}
node=${2:?Specify the AKS node hostname label}
[[ $node =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || { echo "Invalid hostname" >&2; exit 1; }
k=(kubectl -n axolotl-demo)
case $stage in
  first) steps=10 ;;
  resume)
    steps=20
    "${k[@]}" wait --for=condition=complete job/first --timeout=10s
    original=$("${k[@]}" get job first -o jsonpath='{.spec.template.spec.nodeSelector.kubernetes\.io/hostname}')
    [[ -n $original && $original != "$node" ]] || { echo "Choose a different node" >&2; exit 1; }
    ;;
  *) echo "Expected first or resume" >&2; exit 1 ;;
esac

"${k[@]}" create -f - <<YAML
apiVersion: batch/v1
kind: Job
metadata:
  name: $stage
spec:
  backoffLimit: 0
  activeDeadlineSeconds: 1800
  template:
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      nodeSelector:
        kubernetes.io/hostname: "$node"
      tolerations:
        - {key: nvidia.com/gpu, operator: Exists, effect: NoSchedule}
        - {key: kubernetes.azure.com/scalesetpriority, value: spot, effect: NoSchedule}
      containers:
        - name: trainer
          image: axolotlai/axolotl@sha256:da1f6dcb916bbbe83823ad2aa399080ba6d4cc9ca1eb170938f1c95c43a70e8f
          workingDir: /local
          command: [bash, /recipe/train.sh, "$steps"]
          resources:
            requests: {cpu: "8", memory: 48Gi, ephemeral-storage: 40Gi}
            limits: {nvidia.com/gpu: "1"}
          volumeMounts:
            - {name: recipe, mountPath: /recipe, readOnly: true}
            - {name: local, mountPath: /local}
            - {name: shared, mountPath: /share}
            - {name: shm, mountPath: /dev/shm}
      volumes:
        - name: recipe
          configMap: {name: recipe}
        - name: local
          emptyDir: {}
        - name: shared
          persistentVolumeClaim: {claimName: checkpoints}
        - name: shm
          emptyDir: {medium: Memory, sizeLimit: 8Gi}
YAML
