# Only images signed by our own build run, everywhere except in the platform's named namespaces (decisions 3 and 4).
apiVersion: policies.kyverno.io/v1
kind: ImageValidatingPolicy
metadata: {name: signed-images}
spec:
  failurePolicy: Fail
  webhookConfiguration: {timeoutSeconds: 15}
  validationActions: [Deny]
  evaluation: {background: {enabled: false}}
  matchConstraints:
    namespaceSelector:
      matchExpressions:
        - {key: kubernetes.io/metadata.name, operator: NotIn, values: [kube-system, local-path-storage, kyverno, istio-system, flux-system, falco, ingress]}
    resourceRules:
      - {apiGroups: [""], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [pods, pods/ephemeralcontainers]}
  matchImageReferences: [{glob: "*"}]
  credentials: {allowInsecureRegistry: true}
  attestors:
    - name: build
      cosign:
        key:
          data: |
COSIGN_PUB
        ctlog: {insecureIgnoreTlog: true, insecureIgnoreSCT: true}
    # The one supplier on the list: Istio, whose proxy stands beside each workload. The lab's registry holds a copy with Istio's own signature.
    - name: istio
      cosign:
        key:
          data: |
ISTIO_PUB
        ctlog: {insecureIgnoreTlog: true, insecureIgnoreSCT: true}
  validations:
    - expression: "(images.?containers.orValue([]) + images.?initContainers.orValue([]) + images.?ephemeralContainers.orValue([])).all(i, i.startsWith('osa-registry.localhost:5000/istio/proxyv2:') ? verifyImageSignatures(i, [attestors.istio]) > 0 : verifyImageSignatures(i, [attestors.build]) > 0)"
      message: "Every image needs the signature of our own build, or of a supplier on the list."
---
# The machines kept for sensitive workloads accept only the namespaces marked sensitive.
apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata: {name: sensitive-machines}
spec:
  failurePolicy: Fail
  validationActions: [Deny]
  evaluation: {background: {enabled: false}}
  matchConstraints:
    namespaceSelector:
      matchExpressions:
        - {key: osa.lab/sensitive, operator: DoesNotExist}
        - {key: kubernetes.io/metadata.name, operator: NotIn, values: [kube-system, local-path-storage, kyverno, istio-system, flux-system, falco, ingress]}
    resourceRules:
      - {apiGroups: [""], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [pods]}
  validations:
    - expression: "object.spec.?nodeName.orValue('') == '' || request.operation == 'UPDATE'"
      message: "The scheduler chooses the machine."
    - expression: "object.spec.?tolerations.orValue([]).all(t, t.?key.orValue('') != '' && t.key != 'pool')"
      message: "This namespace may not use the machines kept for sensitive workloads."
