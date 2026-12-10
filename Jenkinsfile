pipeline {
    agent any

    parameters {
        string(name: 'SIZE', defaultValue: '10', description: 'Size of the generated SARIF report in MB (positive integer, max 100)')
    }

    stages {
        stage('Validate input') {
            steps {
                script {
                    if (!(params.SIZE ==~ /^[1-9][0-9]*$/) || params.SIZE.toInteger() > 100) {
                        error "SIZE must be a positive integer between 1 and 100 (got '${params.SIZE}')"
                    }
                }
            }
        }
        stage('Register security scans') {
            steps {
                sh "python3 generate-sarif.py ${params.SIZE}"
                registerSecurityScan(artifacts: "${params.SIZE}mb.sarif", format: 'sarif', scanner: 'trivy')
            }
        }
    }
}
