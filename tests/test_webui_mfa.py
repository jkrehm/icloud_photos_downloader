"""Two-factor code entered through the web UI (--mfa-provider webui)."""

import logging
import threading
import time
from unittest import TestCase, mock

from icloudpd.authentication import request_2fa_web
from icloudpd.logger import setup_logger
from icloudpd.server import create_app
from icloudpd.status import Status, StatusExchange


def _icloud(code_is_valid: bool) -> mock.Mock:
    icloud = mock.Mock()
    icloud.trigger_push_notification.return_value = True
    icloud.validate_2fa_code.return_value = code_is_valid
    return icloud


class WebUIMfaTestCase(TestCase):
    def _start(
        self, icloud: mock.Mock, status_exchange: StatusExchange
    ) -> tuple[threading.Thread, list[BaseException]]:
        errors: list[BaseException] = []

        def run() -> None:
            try:
                request_2fa_web(icloud, setup_logger(), status_exchange)
            except BaseException as error:
                errors.append(error)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self._wait_for_status(status_exchange, Status.NEED_MFA)
        return thread, errors

    def _wait_for_status(self, status_exchange: StatusExchange, status: Status) -> None:
        deadline = time.monotonic() + 5
        while status_exchange.get_status() != status:
            if time.monotonic() > deadline:
                self.fail(f"status is {status_exchange.get_status()}, expected {status}")
            time.sleep(0.01)

    def test_valid_code_returns(self) -> None:
        icloud = _icloud(code_is_valid=True)
        status_exchange = StatusExchange()
        thread, errors = self._start(icloud, status_exchange)

        self.assertTrue(status_exchange.set_payload("123456"))
        thread.join(timeout=5)

        self.assertFalse(thread.is_alive(), "request_2fa_web did not return")
        self.assertEqual(errors, [])
        self.assertEqual(status_exchange.get_status(), Status.NO_INPUT_NEEDED)
        icloud.validate_2fa_code.assert_called_once_with("123456")

    def test_invalid_code_asks_again(self) -> None:
        icloud = _icloud(code_is_valid=False)
        status_exchange = StatusExchange()
        thread, errors = self._start(icloud, status_exchange)

        self.assertTrue(status_exchange.set_payload("000000"))
        self._wait_for_status(status_exchange, Status.NEED_MFA)

        self.assertTrue(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(
            status_exchange.get_error(), "Failed to verify two-factor authentication code"
        )

        icloud.validate_2fa_code.return_value = True
        self.assertTrue(status_exchange.set_payload("123456"))
        thread.join(timeout=5)

        self.assertFalse(thread.is_alive(), "request_2fa_web did not return")
        self.assertEqual(errors, [])
        self.assertEqual(status_exchange.get_status(), Status.NO_INPUT_NEEDED)

    def test_new_code_request_sends_another_push(self) -> None:
        icloud = _icloud(code_is_valid=True)
        status_exchange = StatusExchange()
        thread, errors = self._start(icloud, status_exchange)
        icloud.trigger_push_notification.assert_called_once_with()

        self.assertTrue(status_exchange.request_mfa_resend())
        deadline = time.monotonic() + 5
        while icloud.trigger_push_notification.call_count < 2:
            if time.monotonic() > deadline:
                self.fail("no second push was sent")
            time.sleep(0.01)
        self.assertEqual(status_exchange.get_status(), Status.NEED_MFA)

        self.assertTrue(status_exchange.set_payload("123456"))
        thread.join(timeout=5)

        self.assertFalse(thread.is_alive(), "request_2fa_web did not return")
        self.assertEqual(errors, [])
        self.assertEqual(icloud.trigger_push_notification.call_count, 2)
        icloud.validate_2fa_code.assert_called_once_with("123456")


class MfaResendRequestTestCase(TestCase):
    def test_accepted_only_while_waiting_for_code(self) -> None:
        status_exchange = StatusExchange()
        self.assertFalse(status_exchange.request_mfa_resend())
        self.assertFalse(status_exchange.take_mfa_resend_request())

        status_exchange.replace_status(Status.NO_INPUT_NEEDED, Status.NEED_MFA)
        self.assertTrue(status_exchange.request_mfa_resend())

    def test_taking_clears_the_request(self) -> None:
        status_exchange = StatusExchange()
        status_exchange.replace_status(Status.NO_INPUT_NEEDED, Status.NEED_MFA)
        status_exchange.request_mfa_resend()

        self.assertTrue(status_exchange.take_mfa_resend_request())
        self.assertFalse(status_exchange.take_mfa_resend_request())

    def test_clears_previous_code_error(self) -> None:
        status_exchange = StatusExchange()
        status_exchange.replace_status(Status.NO_INPUT_NEEDED, Status.CHECKING_MFA)
        status_exchange.set_error("Failed to verify two-factor authentication code")

        self.assertTrue(status_exchange.request_mfa_resend())
        self.assertIsNone(status_exchange.get_error())

    def test_entering_a_code_drops_the_request(self) -> None:
        status_exchange = StatusExchange()
        status_exchange.replace_status(Status.NO_INPUT_NEEDED, Status.NEED_MFA)
        status_exchange.request_mfa_resend()
        status_exchange.set_payload("123456")

        self.assertFalse(status_exchange.take_mfa_resend_request())


class ResendRouteTestCase(TestCase):
    def test_shows_code_form_with_notice_while_waiting_for_code(self) -> None:
        status_exchange = StatusExchange()
        status_exchange.replace_status(Status.NO_INPUT_NEEDED, Status.NEED_MFA)
        app = create_app(logging.getLogger("test"), status_exchange)

        response = app.test_client().post("/resend")

        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        self.assertIn("A new code was requested", page)
        self.assertIn('hx-post="/code"', page)
        self.assertTrue(status_exchange.take_mfa_resend_request())

    def test_rejected_when_not_waiting_for_code(self) -> None:
        status_exchange = StatusExchange()
        app = create_app(logging.getLogger("test"), status_exchange)

        response = app.test_client().post("/resend")

        self.assertEqual(response.status_code, 400)
        self.assertFalse(status_exchange.take_mfa_resend_request())
