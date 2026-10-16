import { HttpClient } from "@actions/http-client";
import { STEPSECURITY_API_URL } from "./configs";
import * as core from "@actions/core";

export async function isTLSEnabled(owner: string): Promise<boolean> {
  const tlsStatusEndpoint = `${STEPSECURITY_API_URL}/github/${owner}/actions/tls-inspection-status`;
  const httpClient = new HttpClient();
  httpClient.requestOptions = { socketTimeout: 3 * 1000 };
  core.info(`[!] Checking TLS_STATUS: ${owner}`);
  let isEnabled = false;
  try {
    const resp = await httpClient.get(tlsStatusEndpoint);
    if (resp.message.statusCode === 200) {
      isEnabled = true;
      core.info(`[!] TLS_ENABLED: ${owner}`);
    } else {
      core.info(`[!] TLS_NOT_ENABLED: ${owner}`);
    }
  } catch (e) {
    core.info(`[!] Unable to check TLS_STATUS`);
  }

  return isEnabled;
}

export function isGithubHosted() {
  const runnerEnvironment = process.env.RUNNER_ENVIRONMENT || "";
  return runnerEnvironment === "github-hosted";
}
