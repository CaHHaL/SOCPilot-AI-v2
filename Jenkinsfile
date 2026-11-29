// SOCPilot CI/CD pipeline (Jenkins, declarative).
//
//   git push  ->  test -> security scans -> IaC validation -> build images -> scan images
//             ->  smoke test -> push to ECR -> deploy to EKS -> verify (and roll back on failure)
//
// The job itself (GitHub trigger, polling, credentials) is created by jenkins/casc.yaml, and the
// whole Jenkins server is created by Terraform - see docs/jenkins.md. Tools come from jenkins/Dockerfile.
// AWS access comes from the EC2 instance role; AWS_REGION, EKS_CLUSTER_NAME and DASHBOARD_ALLOWED_CIDRS
// are global environment variables set by jenkins/casc.yaml.

pipeline {
    agent any

    options {
        timestamps()
        timeout(time: 90, unit: 'MINUTES')
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '15'))
    }

    parameters {
        booleanParam(name: 'DEPLOY', defaultValue: true,
                     description: 'Push the images to ECR and deploy them to EKS')
        booleanParam(name: 'REQUIRE_APPROVAL', defaultValue: false,
                     description: 'Pause for a manual click before deploying')
        booleanParam(name: 'STRICT_SECURITY', defaultValue: false,
                     description: 'Fail the build when a security scan reports findings (default: mark the stage unstable and continue)')
    }

    environment {
        VENV               = "${JENKINS_HOME}/venvs/socpilot"   // cached between builds so PyTorch is installed once
        AWS_DEFAULT_REGION = "${env.AWS_REGION ?: 'ap-south-1'}"
        CLUSTER            = "${env.EKS_CLUSTER_NAME ?: 'socpilot'}"
    }

    stages {

        stage('Checkout') {
            steps {
                checkout scm
                script {
                    def sha = sh(returnStdout: true, script: 'git rev-parse --short=7 HEAD').trim()
                    env.IMAGE_TAG = "${sha}-${env.BUILD_NUMBER}"      // unique and traceable to the commit
                    currentBuild.displayName = "#${env.BUILD_NUMBER} ${sha}"
                }
            }
        }

        stage('Test') {
            steps {
                sh '''
                    python3 -m venv "$VENV"
                    . "$VENV/bin/activate"
                    pip install -q torch --index-url https://download.pytorch.org/whl/cpu
                    pip install -q -r requirements-dev.txt pip-audit
                    ruff check . --select E9,F63,F7,F82
                    pytest tests -q --junitxml=test-results.xml
                '''
            }
            post { always { junit allowEmptyResults: true, testResults: 'test-results.xml' } }
        }

        stage('Security scans') {
            parallel {
                stage('Secrets (gitleaks)') {
                    steps { script { scan('gitleaks', 'gitleaks detect --source . --redact --exit-code 1') } }
                }
                stage('Dependencies (pip-audit)') {
                    steps {
                        script {
                            scan('pip-audit', '. "$VENV/bin/activate" && pip-audit -r requirements.txt -r dashboard/requirements-dashboard.txt')
                        }
                    }
                }
                stage('IaC + Dockerfiles (Trivy)') {
                    steps { script { scan('trivy config', 'trivy config --severity HIGH,CRITICAL --exit-code 1 --ignorefile .trivyignore .') } }
                }
            }
        }

        stage('Validate IaC') {
            parallel {
                stage('Terraform') {
                    steps {
                        dir('terraform') {
                            sh '''
                                terraform fmt -check -recursive
                                terraform init -backend=false -input=false -no-color
                                terraform validate -no-color
                            '''
                        }
                    }
                }
                stage('Kubernetes manifests') {
                    steps { sh 'kubectl kustomize k8s > /dev/null && echo "manifests render OK"' }
                }
                stage('Compose file') {
                    steps { sh 'cp -n .example.env .env; docker compose config -q; rm -f .env' }
                }
            }
        }

        stage('Build images') {
            steps {
                sh '''
                    docker build -f docker/Dockerfile.dashboard -t socpilot-web:${IMAGE_TAG} .
                    docker build -f docker/Dockerfile.app       -t socpilot-app:${IMAGE_TAG} .
                '''
            }
        }

        stage('Scan images') {
            steps {
                script {
                    scan('trivy image', 'for img in socpilot-web socpilot-app; do trivy image --severity CRITICAL --ignore-unfixed --exit-code 1 ${img}:${IMAGE_TAG} || exit 1; done')
                }
            }
        }

        stage('Smoke test') {
            steps {
                // Containers run on the host daemon, so they are probed from inside with `docker exec`.
                sh '''
                    docker rm -f smoke-web smoke-app 2>/dev/null || true
                    docker run -d --name smoke-web socpilot-web:${IMAGE_TAG}
                    docker run -d --name smoke-app socpilot-app:${IMAGE_TAG}
                    check() {
                      for i in $(seq 1 30); do
                        docker exec "$1" python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:$2/healthz',timeout=3).status==200 else 1)" && return 0
                        sleep 2
                      done
                      docker logs "$1"; return 1
                    }
                    check smoke-web 8080
                    check smoke-app 8000
                '''
            }
            post { always { sh 'docker rm -f smoke-web smoke-app 2>/dev/null || true' } }
        }

        stage('Push to ECR') {
            when { expression { params.DEPLOY } }
            steps {
                sh '''
                    ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
                    REGISTRY="${ACCOUNT}.dkr.ecr.${AWS_DEFAULT_REGION}.amazonaws.com"
                    aws ecr get-login-password --region "$AWS_DEFAULT_REGION" | docker login --username AWS --password-stdin "$REGISTRY"
                    for pair in app:socpilot-app web:socpilot-web; do
                      repo="${pair%%:*}"; local_img="${pair#*:}"
                      docker tag  ${local_img}:${IMAGE_TAG} ${REGISTRY}/socpilot/${repo}:${IMAGE_TAG}
                      docker push ${REGISTRY}/socpilot/${repo}:${IMAGE_TAG}
                    done
                    echo "${REGISTRY}" > registry.txt
                '''
            }
        }

        stage('Approve deploy') {
            when { expression { params.DEPLOY && params.REQUIRE_APPROVAL } }
            steps {
                timeout(time: 30, unit: 'MINUTES') {
                    input message: "Deploy ${env.IMAGE_TAG} to EKS cluster ${env.CLUSTER}?", ok: 'Deploy'
                }
            }
        }

        stage('Deploy to EKS') {
            when { expression { params.DEPLOY } }
            steps {
                sh '''
                    REGISTRY=$(cat registry.txt)
                    aws eks update-kubeconfig --region "$AWS_DEFAULT_REGION" --name "$CLUSTER"

                    # On the very first run the cluster may still be finishing Terraform's bootstrap
                    # (namespace, storage classes, secrets) - wait for it instead of failing.
                    echo "Waiting for the cluster bootstrap..."
                    for i in $(seq 1 90); do
                      if kubectl -n socpilot get secret socpilot-secrets >/dev/null 2>&1 && kubectl get storageclass efs-sc gp3 >/dev/null 2>&1; then
                        echo "bootstrap ready"; break
                      fi
                      sleep 20
                    done

                    cd k8s
                    kustomize edit set image \
                      "socpilot-app=${REGISTRY}/socpilot/app:${IMAGE_TAG}" \
                      "socpilot-web=${REGISTRY}/socpilot/web:${IMAGE_TAG}"
                    kubectl apply -k .

                    # Only trusted networks (your IP + this server) may reach the dashboard load balancer.
                    if [ -n "${DASHBOARD_ALLOWED_CIDRS:-}" ]; then
                      RANGES=$(echo "$DASHBOARD_ALLOWED_CIDRS" | tr ',' '\n' | sed 's/.*/"&"/' | paste -sd, -)
                      kubectl -n socpilot patch svc dashboard --type merge -p "{\\"spec\\":{\\"loadBalancerSourceRanges\\":[${RANGES}]}}"
                    fi

                    if ! kubectl -n socpilot rollout status statefulset/chroma --timeout=600s \
                       || ! kubectl -n socpilot rollout status deploy/siem-server --timeout=900s \
                       || ! kubectl -n socpilot rollout status deploy/dashboard --timeout=600s; then
                      echo "Rollout FAILED - rolling back to the previous release"
                      kubectl -n socpilot rollout undo deploy/siem-server || true
                      kubectl -n socpilot rollout undo deploy/dashboard || true
                      exit 1
                    fi
                '''
            }
        }

        stage('Verify') {
            when { expression { params.DEPLOY } }
            steps {
                sh '''
                    host() { kubectl -n socpilot get svc "$1" -o jsonpath='{.status.loadBalancer.ingress[0].hostname}'; }
                    for i in $(seq 1 60); do DASH=$(host dashboard); SIEM=$(host siem-server); [ -n "$DASH" ] && [ -n "$SIEM" ] && break; sleep 10; done
                    echo "Load balancers: dashboard=$DASH  webhook=$SIEM"

                    # DNS and target registration of a new load balancer take a few minutes.
                    for i in $(seq 1 60); do
                      curl -fsS --max-time 5 "http://$DASH/healthz" >/dev/null 2>&1 && curl -fsS --max-time 5 "http://$SIEM:8000/healthz" >/dev/null 2>&1 && ok=1 && break
                      sleep 10
                    done
                    [ "${ok:-0}" = "1" ] || { echo "Endpoints did not become healthy in time"; exit 1; }

                    # Send one test alert so the dashboard shows a report right away (non-fatal).
                    TOKEN=$(kubectl -n socpilot get secret socpilot-secrets -o jsonpath='{.data.WAZUH_WEBHOOK_TOKEN}' | base64 -d)
                    python3 agent/socpilot_agent.py --server "http://$SIEM:8000" --token "$TOKEN" --test || true

                    echo ""
                    echo "============================================================"
                    echo " DEPLOYED  ${IMAGE_TAG}"
                    echo " Website    : http://$DASH/"
                    echo " Dashboard  : http://$DASH/dashboard   (user admin)"
                    echo " Setup guide: http://$DASH/setup"
                    echo " Webhook    : http://$SIEM:8000"
                    echo "============================================================"
                '''
            }
        }
    }

    post {
        success { echo 'Pipeline finished successfully.' }
        failure { echo 'Pipeline failed - see the stage that turned red.' }
        cleanup { sh 'docker image prune -f >/dev/null 2>&1 || true' }
    }
}

// Runs a security scan. By default findings are reported: the stage turns yellow (unstable) but the
// build stays green and continues. Tick STRICT_SECURITY to make findings fail the build.
def scan(String name, String command) {
    int rc = sh(returnStatus: true, script: command)
    if (rc != 0) {
        String msg = "${name}: findings reported (exit ${rc})"
        if (params.STRICT_SECURITY) {
            error(msg)
        }
        catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
            error(msg + ' - not blocking; enable STRICT_SECURITY to enforce')
        }
    }
}
