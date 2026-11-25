// SOCPilot CI/CD pipeline (Jenkins, declarative).
//
//   every commit : test -> security scans -> IaC validation -> build images -> scan images -> smoke test
//   version tag  : ... -> push to ECR -> manual approval -> deploy to EKS
//
// Use a Multibranch Pipeline job (discover branches AND tags). See docs/jenkins.md.
// Tools (python, docker, terraform, kubectl, kustomize, trivy, gitleaks, aws) come from jenkins/Dockerfile.

pipeline {
    agent any

    options {
        timestamps()
        timeout(time: 60, unit: 'MINUTES')
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '20'))
    }

    triggers {
        pollSCM('H/5 * * * *')   // works without a public webhook endpoint
    }

    parameters {
        string(name: 'AWS_REGION', defaultValue: 'us-east-1', description: 'AWS region of the cluster and ECR')
        string(name: 'EKS_CLUSTER_NAME', defaultValue: 'socpilot', description: 'EKS cluster name (terraform output cluster_name)')
        booleanParam(name: 'USE_STATIC_AWS_KEYS', defaultValue: false,
                     description: 'Use the Jenkins credential "aws-creds" (username=key id, password=secret) instead of the EC2 instance profile')
    }

    environment {
        VENV     = "${JENKINS_HOME}/venvs/socpilot"          // cached between builds so torch is not reinstalled
        IMAGE_TAG = "${env.TAG_NAME ?: 'build-' + env.BUILD_NUMBER}"
    }

    stages {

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
                    steps { sh 'gitleaks detect --source . --redact --exit-code 1' }
                }
                stage('Dependencies (pip-audit)') {
                    steps {
                        sh '''
                            . "$VENV/bin/activate"
                            pip-audit -r requirements.txt -r dashboard/requirements-dashboard.txt
                        '''
                    }
                }
                stage('IaC + Dockerfiles (Trivy)') {
                    steps { sh 'trivy config --severity HIGH,CRITICAL --exit-code 1 --ignorefile .trivyignore .' }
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
                                terraform init -backend=false -input=false
                                terraform validate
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
                sh '''
                    for img in socpilot-web socpilot-app; do
                      trivy image --severity CRITICAL --ignore-unfixed --exit-code 1 ${img}:${IMAGE_TAG}
                    done
                '''
            }
        }

        stage('Smoke test') {
            steps {
                // Containers run on the host daemon, so we probe them from inside with `docker exec`.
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
            when { buildingTag() }
            steps {
                withAws {
                    sh '''
                        ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
                        REGISTRY="${ACCOUNT}.dkr.ecr.${AWS_REGION}.amazonaws.com"
                        aws ecr get-login-password --region "$AWS_REGION" | docker login --username AWS --password-stdin "$REGISTRY"
                        for pair in app:socpilot-app web:socpilot-web; do
                          repo="${pair%%:*}"; local_img="${pair#*:}"
                          docker tag  ${local_img}:${IMAGE_TAG} ${REGISTRY}/socpilot/${repo}:${IMAGE_TAG}
                          docker push ${REGISTRY}/socpilot/${repo}:${IMAGE_TAG}
                        done
                        echo "${REGISTRY}" > registry.txt
                    '''
                }
            }
        }

        stage('Approve production deploy') {
            when { buildingTag() }
            steps {
                timeout(time: 30, unit: 'MINUTES') {
                    input message: "Deploy ${IMAGE_TAG} to EKS cluster ${params.EKS_CLUSTER_NAME}?", ok: 'Deploy'
                }
            }
        }

        stage('Deploy to EKS') {
            when { buildingTag() }
            steps {
                withAws {
                    sh '''
                        REGISTRY=$(cat registry.txt)
                        aws eks update-kubeconfig --region "$AWS_REGION" --name "$EKS_CLUSTER_NAME"
                        cd k8s
                        kustomize edit set image \
                          "socpilot-app=${REGISTRY}/socpilot/app:${IMAGE_TAG}" \
                          "socpilot-web=${REGISTRY}/socpilot/web:${IMAGE_TAG}"
                        kubectl apply -k .
                        kubectl -n socpilot rollout status deploy/siem-server --timeout=300s
                        kubectl -n socpilot rollout status deploy/dashboard --timeout=180s
                    '''
                }
            }
        }
    }

    post {
        failure { echo 'Pipeline failed - see the stage that turned red.' }
        cleanup { sh 'docker image prune -f >/dev/null 2>&1 || true' }
    }
}

// AWS credentials: the EC2 instance profile by default (nothing to configure), or the
// "aws-creds" Jenkins credential when the USE_STATIC_AWS_KEYS parameter is ticked.
def withAws(Closure body) {
    if (params.USE_STATIC_AWS_KEYS) {
        withCredentials([usernamePassword(credentialsId: 'aws-creds',
                                          usernameVariable: 'AWS_ACCESS_KEY_ID',
                                          passwordVariable: 'AWS_SECRET_ACCESS_KEY')]) {
            body()
        }
    } else {
        body()
    }
}
