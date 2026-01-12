#!/usr/bin/env bash
#
# eBPF Container Test Script
# This script builds and runs the eBPF test container with all necessary privileges
# for kernel-level eBPF operations.

set -e

# Script configuration
CONTAINER_NAME="ebpf-test"
IMAGE_NAME="ash-ebpf:latest"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Logging functions
log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_success() { echo -e "${GREEN}[SUCCESS]${NC} $1"; }
log_warning() { echo -e "${YELLOW}[WARNING]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

# Check if Docker is available
check_docker() {
    if ! command -v docker &> /dev/null; then
        log_error "Docker is not installed or not in PATH"
        exit 1
    fi

    if ! docker info &> /dev/null; then
        log_error "Docker daemon is not running or not accessible"
        log_info "Try: sudo systemctl start docker"
        exit 1
    fi

    log_info "Docker is available and running"
}

# Check if we can run privileged containers
check_privileges() {
    if ! docker run --rm --privileged ubuntu:22.04 echo "Privilege test passed" &> /dev/null; then
        log_warning "Cannot run privileged containers"
        log_info "Make sure Docker can run privileged containers"
        return 1
    fi
    log_info "Privileged container support confirmed"
}

# Build the Docker image
build_image() {
    log_info "Building eBPF test container image..."

    cd "$SCRIPT_DIR"

    # Check if Dockerfile exists
    if [[ ! -f "Dockerfile" ]]; then
        log_error "Dockerfile not found in $SCRIPT_DIR"
        exit 1
    fi

    # Build the image with build-time optimizations
    docker build \
        --tag "$IMAGE_NAME" \
        --build-arg BUILDKIT_INLINE_CACHE=1 \
        . || {
        log_error "Docker build failed"
        exit 1
    }

    log_success "Container image built successfully: $IMAGE_NAME"
}

# Run the container with full privileges
run_container() {
    local command="${1:-./run_tests.sh}"

    log_info "Starting eBPF test container with command: $command"
    log_warning "Running with full privileges for eBPF kernel access"

    # Clean up any existing container with the same name
    docker rm -f "$CONTAINER_NAME" &> /dev/null || true

    # Run the container with all necessary privileges and capabilities
    docker run \
        --name "$CONTAINER_NAME" \
        --rm \
        --privileged \
        --cap-add=ALL \
        --security-opt seccomp=unconfined \
        --security-opt apparmor=unconfined \
        -v /sys:/sys:rw \
        -v /proc:/proc:rw \
        -v /dev:/dev:rw \
        -v /lib/modules:/lib/modules:ro \
        --pid=host \
        --network=host \
        --env RUST_BACKTRACE=1 \
        --env RUST_LOG=debug \
        "$IMAGE_NAME" \
        "$command" || {
        log_error "Container execution failed"
        return 1
    }

    log_success "Container execution completed successfully"
}

# Run interactive container for debugging
run_interactive() {
    log_info "Starting interactive eBPF debug container..."
    log_warning "Running with full privileges for eBPF kernel access"

    docker rm -f "$CONTAINER_NAME-debug" &> /dev/null || true

    docker run \
        --name "$CONTAINER_NAME-debug" \
        --rm \
        -it \
        --privileged \
        --cap-add=ALL \
        --security-opt seccomp=unconfined \
        --security-opt apparmor=unconfined \
        -v /sys:/sys:rw \
        -v /proc:/proc:rw \
        -v /dev:/dev:rw \
        -v /lib/modules:/lib/modules:ro \
        --pid=host \
        --network=host \
        --env RUST_BACKTRACE=1 \
        --env RUST_LOG=debug \
        --workdir /workspace \
        "$IMAGE_NAME" \
        /bin/bash
}

# Quick test runner (minimal tests)
run_quick_test() {
    log_info "Running quick validation tests..."
    run_container "./quick_test.sh"
}

# Full test suite runner
run_full_tests() {
    log_info "Running comprehensive eBPF test suite..."
    run_container "./run_tests.sh"
}

# Clean up Docker resources
cleanup() {
    log_info "Cleaning up Docker resources..."

    # Remove containers
    docker rm -f "$CONTAINER_NAME" "$CONTAINER_NAME-debug" &> /dev/null || true

    # Optionally remove image (uncomment if desired)
    # docker rmi "$IMAGE_NAME" &> /dev/null || true

    log_success "Cleanup completed"
}

# Display usage information
usage() {
    echo "eBPF Container Test Script"
    echo "=========================="
    echo ""
    echo "Usage: $0 [COMMAND]"
    echo ""
    echo "Commands:"
    echo "  build          Build the eBPF test container image"
    echo "  test           Run quick validation tests"
    echo "  test-full      Run comprehensive test suite"
    echo "  interactive    Start interactive debugging session"
    echo "  run <cmd>      Run custom command in container"
    echo "  cleanup        Clean up Docker resources"
    echo "  check          Check prerequisites"
    echo "  help           Show this help message"
    echo ""
    echo "Examples:"
    echo "  $0 build                    # Build the container"
    echo "  $0 test                     # Run quick tests"
    echo "  $0 test-full                # Run all tests"
    echo "  $0 interactive              # Debug interactively"
    echo "  $0 run 'cargo test'         # Run specific command"
    echo "  $0 cleanup                  # Clean up afterwards"
    echo ""
    echo "Requirements:"
    echo "  - Docker with privileged container support"
    echo "  - Root access or docker group membership"
    echo "  - Kernel with eBPF support (Linux 4.4+)"
    echo ""
    echo "Security Note:"
    echo "  This script runs containers with extensive privileges"
    echo "  required for eBPF kernel operations. Use with caution."
}

# Check system requirements
check_system() {
    log_info "Checking system requirements..."

    # Check kernel version
    local kernel_version
    kernel_version=$(uname -r)
    log_info "Kernel version: $kernel_version"

    # Check if BPF is enabled
    if [[ -d /sys/fs/bpf ]] || grep -q bpf /proc/filesystems; then
        log_success "BPF filesystem support detected"
    else
        log_warning "BPF filesystem support may not be available"
    fi

    # Check cgroup support
    if [[ -d /sys/fs/cgroup ]]; then
        log_success "Cgroup filesystem available"
    else
        log_warning "Cgroup filesystem not found"
    fi

    # Check if running as root or in docker group
    if [[ $EUID -eq 0 ]] || groups | grep -q docker; then
        log_success "Sufficient privileges for Docker operations"
    else
        log_warning "May need root privileges or docker group membership"
    fi
}

# Main script logic
main() {
    local command="${1:-help}"

    case "$command" in
        "build")
            check_docker
            build_image
            ;;
        "test")
            check_docker
            check_privileges
            run_quick_test
            ;;
        "test-full")
            check_docker
            check_privileges
            run_full_tests
            ;;
        "interactive"|"debug")
            check_docker
            check_privileges
            run_interactive
            ;;
        "run")
            if [[ -z "$2" ]]; then
                log_error "Please specify a command to run"
                echo "Example: $0 run 'cargo test'"
                exit 1
            fi
            check_docker
            check_privileges
            run_container "$2"
            ;;
        "cleanup")
            cleanup
            ;;
        "check")
            check_system
            check_docker
            check_privileges
            ;;
        "help"|"--help"|"-h")
            usage
            ;;
        *)
            log_error "Unknown command: $command"
            echo ""
            usage
            exit 1
            ;;
    esac
}

# Handle script interruption
trap 'log_warning "Script interrupted, cleaning up..."; cleanup; exit 130' INT TERM

# Run main function with all arguments
main "$@"
