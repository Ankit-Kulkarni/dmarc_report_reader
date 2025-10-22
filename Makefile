# Go project Makefile for tests and coverage

.PHONY: test cover clean

# Run all tests with verbose output and coverage
test:
	go test -v -cover ./...

# Generate full coverage report in HTML and text
cover:
	@echo "Running tests with coverage..."
	go test -coverprofile=coverage.out ./...
	@echo "Generating HTML coverage report..."
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage summary:"
	go tool cover -func=coverage.out | tail -n 1

# Clean coverage files
clean:
	rm -f coverage.out coverage.html

