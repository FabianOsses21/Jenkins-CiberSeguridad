pipeline {
    agent { label 'windows-docker' }
    options {
        disableConcurrentBuilds()
        skipDefaultCheckout()
        timeout(time: 30, unit: 'MINUTES')
    }
    parameters {
        booleanParam(name: 'DEPLOY', defaultValue: false, description: 'Desplegar main en el host autorizado')
    }
    stages {
        stage('Construcción') {
            steps {
                checkout scm
                script {
                    def revision = bat(returnStdout: true, script: '@git rev-parse HEAD').trim()
                    env.CI_PROJECT = 'flask-ci-' + env.BUILD_TAG.toLowerCase().replaceAll(/[^a-z0-9-]+/, '-')
                    env.APP_REVISION = revision
                    env.APP_IMAGE = 'flask-app:' + revision
                    env.CHECKS_IMAGE = 'flask-checks:' + revision
                }
                bat '''
                    @echo off
                    if not exist reports mkdir reports
                    if exist reports\\*.json del /q reports\\*.json
                    if exist reports\\deploy-health.txt del /q reports\\deploy-health.txt
                    docker build --pull --target runtime -t %APP_IMAGE% . || exit /b 1
                    docker build --target checks -t %CHECKS_IMAGE% . || exit /b 1
                '''
            }
        }
        stage('Pruebas') {
            parallel {
                stage('Regresión') {
                    steps {
                        bat 'docker run --rm %CHECKS_IMAGE% python -m unittest discover -s tests -v'
                    }
                }
                stage('Código y dependencias') {
                    steps {
                        bat '''
                            @echo off
                            docker run --rm %CHECKS_IMAGE% /opt/checks/bin/bandit -ll -ii -f json vulnerable_app.py create_db.py serve.py > reports/bandit.json
                            set SAST=%ERRORLEVEL%
                            docker run --rm %CHECKS_IMAGE% /opt/checks/bin/pip-audit -r requirements.txt --strict -f json > reports/pip-audit.json
                            if errorlevel 1 exit /b 1
                            exit /b %SAST%
                        '''
                    }
                }
                stage('OWASP ZAP pasivo') {
                    steps {
                        bat '''
                            @echo off
                            if exist reports\\zap.json del reports\\zap.json
                            docker compose -p %CI_PROJECT% -f compose.ci.yml up -d --wait app || exit /b 1
                            docker compose -p %CI_PROJECT% -f compose.ci.yml run --rm --no-deps zap || exit /b 1
                            if not exist reports\\zap.json exit /b 1
                        '''
                    }
                    post {
                        always {
                            bat 'docker compose -p %CI_PROJECT% -f compose.ci.yml down'
                        }
                    }
                }
            }
        }
        stage('Despliegue') {
            when {
                allOf {
                    branch 'main'
                    expression { params.DEPLOY && !env.CHANGE_ID }
                }
            }
            steps {
                bat '''
                    @echo off
                    if not defined FLASK_PROD_ENV exit /b 1
                    if not defined FLASK_PROD_ROOT exit /b 1
                    set "DEPLOY_DIR=%FLASK_PROD_ROOT%\\%APP_REVISION%"
                    if not exist "%DEPLOY_DIR%" mkdir "%DEPLOY_DIR%" || exit /b 1
                    copy /y compose.yml "%DEPLOY_DIR%\\compose.yml" > nul || exit /b 1
                    robocopy monitoring "%DEPLOY_DIR%\\monitoring" /E /NFL /NDL /NJH /NJS /NP
                    if errorlevel 8 exit /b 1
                    docker compose --env-file "%FLASK_PROD_ENV%" -f "%DEPLOY_DIR%\\compose.yml" -p flask-prod up -d --wait --wait-timeout 120 || exit /b 1
                    curl.exe --fail --silent --show-error http://127.0.0.1:8000/healthz > reports\\deploy-health.txt
                '''
            }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: 'reports/*', allowEmptyArchive: true
        }
    }
}


