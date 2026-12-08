// NOTE — container engine is Podman on this VM, not Docker.
// Docker cannot execute containers here (runc setns + libnetwork are
// blocked: nested VM, no NET_ADMIN, no cgroup delegation). Podman +
// crun + --network host works. The Dockerfiles are unchanged and the
// images are Docker-format; on a normal machine `docker build` /
// `docker run` work as the README documents. `podman exec` does NOT
// work here (setns blocked), so seeding is done in the start command
// where needed, and the smoke test curls localhost from the agent.
// FORENSIX — Digital Forensics Management System
// Declarative CI pipeline: syntax/import tests, Docker build, container
// smoke test, archive test log. Runs on the local Jenkins agent; the repo
// is the local git checkout at /home/hatch/workspace/projects/digital-forensics.
pipeline {
    agent any

    environment {
        // Proxy for pip/curl on this VM (local forwarding proxy).
        HTTP_PROXY = 'http://127.0.0.1:8888'
        HTTPS_PROXY = 'http://127.0.0.1:8888'
        NO_PROXY = 'localhost,127.0.0.1'
        IMAGE = 'digital-forensics:latest'
        CONTAINER = 'forensics-smoke'
    }

    stages {
        stage('Checkout') {
            steps {
                git url: 'file:///home/hatch/workspace/projects/digital-forensics', branch: 'main'
            }
        }

        stage('Test') {
            // No qa_test.py exists in this repo, so the check is:
            // byte-compile app.py, install the real dependencies into a
            // throwaway venv, and import the app module (proves every
            // import in app.py resolves against requirements.txt).
            steps {
                sh 'python3 -m pip wheel --no-cache-dir -w vendor -r requirements.txt'
                sh '''
                    {
                        echo "== py_compile =="
                        python3 -m py_compile app.py
                        echo "== venv + dependencies =="
                        python3 -m venv .venv-ci
                        . .venv-ci/bin/activate
                        pip install --quiet --no-cache-dir -r requirements.txt
                        echo "== import check =="
                        python3 -c "import app; print('app import OK')"
                    } 2>&1 | tee test.log
                '''
            }
        }

        stage('Image Build') {
            steps {
                sh 'podman build --network host -t digital-forensics:latest .'
            }
        }

        stage('Smoke Test') {
            steps {
                // Podman + --network host: the app answers on
                // http://localhost:5007/ and the smoke test is a plain
                // curl from the agent. No exec into the container.
                sh '''
                    podman rm -f forensics-smoke || true
                    podman run -d --network host --name forensics-smoke digital-forensics:latest sh -c "python3 seed.py && exec gunicorn --bind 0.0.0.0:5007 --workers 1 app:app"
                    for i in $(seq 1 30); do
                        if curl -fs http://localhost:5007/ > /dev/null 2>&1; then
                            echo "UP after ${i}s"
                            break
                        fi
                        sleep 1
                    done
                    curl -f http://localhost:5007/ -o smoke.html || { echo "smoke test FAILED"; podman logs forensics-smoke || true; exit 1; }
                    echo "Smoke test passed: HTTP 200 on /"
                '''
            }
        }

        stage('Archive') {
            steps {
                archiveArtifacts artifacts: 'test.log', allowEmptyArchive: true
            }
        }
    }

    post {
        always {
            sh 'podman stop forensics-smoke || true'
            sh 'podman rm forensics-smoke || true'
            sh 'rm -rf .venv-ci || true'
        }
    }
}
