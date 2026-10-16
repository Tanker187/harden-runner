import nock from "nock";
import { STEPSECURITY_API_URL } from "./configs";
import { isTLSEnabled } from "./tls-inspect";

test("tls-inspect enabled", async () => {
  const owner = "h0x0er";
  const expected = true;

  const resp = nock(`${STEPSECURITY_API_URL}`)
    .get(`/github/${owner}/actions/tls-inspection-status`)
    .reply(200, "");

  const got = await isTLSEnabled(owner);

  expect(got).toEqual(expected);
});

test("tls-inspect not enabled", async () => {
  const owner = "step-security";
  const expected = false;

  const resp = nock(`${STEPSECURITY_API_URL}`)
    .get(`/github/${owner}/actions/tls-inspection-status`)
    .reply(401, "");

  const got = await isTLSEnabled(owner);

  expect(got).toEqual(expected);
});
