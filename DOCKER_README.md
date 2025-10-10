# Docker Setup for AWS CodeBuild

This directory contains Docker configuration files for building the `ztl` Rust application with AWS CodeBuild, including cross-compilation support for multiple platforms.

## Files Overview

- **`Dockerfile`** - Multi-stage Docker image with Rust toolchain and cross-compilation tools
- **`docker-compose.yml`** - Local development and testing environment
- **`buildspec-docker.yml`** - Simplified buildspec for use with custom Docker image
- **`.dockerignore`** - Optimizes Docker build by excluding unnecessary files

## Features

### Cross-Platform Compilation Support
- **Linux x86_64** - Native compilation
- **Windows x86_64** - Cross-compilation using MinGW
- **macOS x86_64** - Cross-compilation using Clang
- **macOS ARM64** - Cross-compilation using Clang

### Pre-installed Tools
- Rust stable toolchain with cross-compilation targets
- AWS CLI v2
- Cross-compilation toolchains (MinGW, Clang/LLVM)
- System dependencies (OpenSSL, XCB, DBus, etc.)
- Build tools (CMake, NASM, pkg-config)

## Local Development

### Building the Docker Image

```bash
# Build the Docker image
docker build -t rust-zlt-builder .

# Or use docker-compose
docker-compose build
```

### Running Interactive Development Environment

```bash
# Start an interactive shell in the container
docker-compose run --rm rust-zlt-builder

# Inside the container, you can run:
cargo build --release                           # Build for Linux
cargo build --release --target x86_64-pc-windows-gnu  # Build for Windows
cargo build --release --target x86_64-apple-darwin    # Build for macOS x86_64
cargo build --release --target aarch64-apple-darwin   # Build for macOS ARM64
```

### Testing Cross-Compilation

```bash
# Test all platform builds
docker-compose run --rm rust-zlt-builder bash -c "
  cargo build --release --target x86_64-unknown-linux-gnu &&
  cargo build --release --target x86_64-pc-windows-gnu &&
  cargo build --release --target x86_64-apple-darwin &&
  cargo build --release --target aarch64-apple-darwin
"
```

### Running the Application Locally

```bash
# Build and run the application
docker-compose up rust-zlt-app
```

## AWS CodeBuild Integration

### Option 1: Use Custom Docker Image

1. **Push Docker image to ECR:**
   ```bash
   # Build and tag the image
   docker build -t rust-zlt-builder .
   
   # Tag for ECR (replace with your account ID and region)
   docker tag rust-zlt-builder:latest 123456789012.dkr.ecr.us-east-1.amazonaws.com/rust-zlt-builder:latest
   
   # Push to ECR
   aws ecr get-login-password --region us-east-1 | docker login --username AWS --password-stdin 123456789012.dkr.ecr.us-east-1.amazonaws.com
   docker push 123456789012.dkr.ecr.us-east-1.amazonaws.com/rust-zlt-builder:latest
   ```

2. **Update CodeBuild project to use custom image:**
   ```yaml
   # In your CodeBuild project configuration
   environment:
     type: LINUX_CONTAINER
     image: 123456789012.dkr.ecr.us-east-1.amazonaws.com/rust-zlt-builder:latest
     computeType: BUILD_GENERAL1_MEDIUM
   ```

3. **Use the simplified buildspec:**
   - Replace your current `buildspec.yml` with `buildspec-docker.yml`
   - Or rename `buildspec-docker.yml` to `buildspec.yml`

### Option 2: Build Docker Image in CodeBuild

Add this to your existing buildspec.yml in the `pre_build` phase:

```yaml
pre_build:
  commands:
    - echo "Building custom Docker image..."
    - docker build -t rust-zlt-builder .
    - echo "Switching to custom container..."
    # Continue with build commands inside the custom image
```

## Environment Variables

The Docker container supports these environment variables:

- `AWS_ACCESS_KEY_ID` - AWS access key
- `AWS_SECRET_ACCESS_KEY` - AWS secret key
- `AWS_SESSION_TOKEN` - AWS session token (if using temporary credentials)
- `AWS_REGION` - AWS region (default: ap-south-1)
- `AWS_S3_BUCKET` - S3 bucket for artifacts (default: ztl-exe)
- `CARGO_TERM_COLOR` - Cargo output coloring (default: always)
- `APP_NAME` - Application name (default: ztl)
- `RUST_LOG` - Rust logging level

## Troubleshooting

### Common Issues

1. **Windows cross-compilation fails:**
   - Ensure MinGW toolchain is properly installed
   - Check that `PKG_CONFIG_ALLOW_CROSS_x86_64_pc_windows_gnu=0` is set

2. **macOS cross-compilation fails:**
   - macOS SDK is not included (licensing restrictions)

3. **Build cache issues:**
   - Clear Docker volumes: `docker-compose down -v`
   - Rebuild image: `docker-compose build --no-cache`

### What Happens Automatically:

1. **GitHub webhook** triggers CodeBuild on push
2. **CodeBuild pulls** your repository
3. **Docker builds** your image (compiles Linux binary reliably)
4. **buildspec.yml runs**:
   - Extracts Linux binary from Docker
   - Builds Windows/macOS in CodeBuild environment
   - Uploads all successful builds to S3 bucket `ztl-exe`
5. **Artifacts available** in S3 for downloads

### Security Considerations

- Never include AWS credentials in the Docker image
- Use IAM roles for CodeBuild instead of hardcoded credentials
- Regularly update base images for security patches
- Use specific version tags instead of `latest` in production
## Monitoring and Logging

The container includes comprehensive logging for:
- Build progress for each target platform
- Cross-compilation environment setup
- Dependency installation status
- Upload progress to S3

Monitor build logs in AWS CodeBuild console for detailed information about each build phase.
