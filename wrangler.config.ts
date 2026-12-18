import { defineWranglerConfig } from "wrangler/experimental-config";

const WORKER_BUILD_CMD =
  '(worker-build --version 2>/dev/null | grep -q "^0\\.9\\." || cargo install -q "worker-build@^0.9") && worker-build --profile wasm-release';

export default defineWranglerConfig(({ mode }) => {
  switch (mode) {
    case "user":
      return {
        build: {
          command: `./build-web.sh && ${WORKER_BUILD_CMD}`,
          cwd: "user_worker",
        },
        assetsDirectory: "./user_worker/assets",
        types: { generate: false },
      };
    case "admin":
      return {
        build: {
          command: `./build-web.sh && ${WORKER_BUILD_CMD}`,
          cwd: "admin_dashboard_worker",
        },
        assetsDirectory: "./admin_dashboard_worker/assets",
        types: { generate: false },
      };
    case "gateway":
      return {
        build: {
          command: WORKER_BUILD_CMD,
          cwd: "gateway_worker",
        },
        types: { generate: false },
      };
    default:
      throw new Error(
        `Missing or unsupported --mode (${mode ?? "none"}). Select a Worker with --mode user, --mode admin, or --mode gateway (or run npm run build:user, build:admin, or build:gateway).`,
      );
  }
});
