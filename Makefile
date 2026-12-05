.PHONY: run test benchmark docker-run

run:
	node --test tests/*.test.mjs
	node src/main.mjs --calls 100000 --workers 4

test:
	node --test tests/*.test.mjs

benchmark:
	node src/main.mjs --calls 100000 --workers 4

docker-run:
	docker build -t yubi-voice-safety .
	docker run --rm yubi-voice-safety
