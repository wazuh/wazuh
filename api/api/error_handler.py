# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is a free software; you can redistribute it and/or modify it under the terms of GPLv2

import logging

from connexion.lifecycle import ConnexionRequest, ConnexionResponse
from connexion import exceptions
from connexion.security import AbstractSecurityHandler

from content_size_limit_asgi.errors import ContentSizeExceeded

from api.authentication import decode_token
from api.middlewares import LOGIN_ENDPOINT, RUN_AS_LOGIN_ENDPOINT, charge_request, rate_limited, \
    refuse_before_authentication
from api.api_exception import ExpectFailedException
from api.controllers.util import json_response, build_recursion_error_response, ERROR_CONTENT_TYPE
from api.util import raise_if_exc
from wazuh.core.exception import WazuhException

logger = logging.getLogger('wazuh-api')


def _cleanup_detail_field(detail: str) -> str:
    """Replace double endlines with '. ' and simple endlines with ''.

    Parameters
    ----------
    detail : str
        String to be modified.

    Returns
    -------
    str
        New value for the detail field.
    """
    return ' '.join(str(detail).replace("\n\n", ". ").replace("\n", "").split())


async def expect_failed_error_handler(request: ConnexionRequest, exc: ExpectFailedException) -> ConnexionResponse:
    """Handler for the 'Expect' HTTP header.
    
    Parameters
    ----------
    request : ConnexionRequest
        Incoming request.

    Returns
    -------
    Response
        HTTP Response returned to the client.
    """
    problem = {
        "title": "Expectation failed",
    }
    if exc.detail:
        problem['detail'] = exc.detail

    return json_response(data=problem, pretty=request.query_params.get('pretty', 'false') == 'true',
                         status_code=exc.status, content_type=ERROR_CONTENT_TYPE)


async def unauthorized_error_handler(request: ConnexionRequest,
                                     exc: exceptions.Unauthorized) -> ConnexionResponse:
    """Unauthorized Exception Error handler.
    
    Parameters
    ----------
    request : ConnexionRequest
        Incomming request.
    exc : Unauthorized
        Raised exception.
 
    Returns
    -------
    Response
        HTTP Response returned to the client.
    """
    problem = {
        "title": "Unauthorized",
    }
    if request.scope['path'] in {LOGIN_ENDPOINT, RUN_AS_LOGIN_ENDPOINT} and \
        request.method in {'GET', 'POST'}:
        problem["detail"] = "Invalid credentials"
    else:
        problem.update({'detail': exc.detail} \
                            if 'token_info' not in request.context \
                            else {})
    return json_response(data=problem, pretty=request.query_params.get('pretty', 'false') == 'true',
                         status_code=exc.status_code, content_type=ERROR_CONTENT_TYPE)


async def http_error_handler(request: ConnexionRequest,
                             exc: exceptions.HTTPException) -> ConnexionResponse:
    """HTTPError Exception Error handler.

    A 404 or 405 is answered with a 401 unless the request carries a valid bearer token, so that an
    unauthenticated caller cannot tell which routes and methods exist. No rate-limit middleware
    charges either, so they are charged here, once the token is checked, to the bucket a declared
    route would charge.

    Parameters
    ----------
    request : ConnexionRequest
        Incomming request.
    exc : HTTPException
        Raised exception.

    Returns
    -------
    Response
        HTTP Response returned to the client.
    """

    status_code = exc.status_code
    problem = {
        'title': exc.detail,
        "detail": f"{exc.status_code}: {exc.detail}",
    }
    # connexion applies the security requirement only to a request that matched an operation, so
    # these two never went through authentication. The 401 is built here, not by
    # `unauthorized_error_handler`, which words it "Invalid credentials" on the login paths.
    if status_code in {404, 405}:
        # connexion's router raises a 405 above CheckRateLimitsMiddleware, which a 404 went through
        if status_code == 405 and (error_code := await refuse_before_authentication(request)):
            return await problem_error_handler(request, rate_limited(request, error_code))
        authenticated = True
        try:
            auth_type, token = AbstractSecurityHandler.get_auth_header_value(request)
            if auth_type != 'bearer':
                raise exceptions.Unauthorized("No authorization token provided")
            await decode_token(token)
        except exceptions.Unauthorized as unauthorized:
            authenticated = False
            status_code = unauthorized.status_code
            problem = {"title": "Unauthorized", "detail": unauthorized.detail}
        except Exception as error:
            # An exception raised in here is not dispatched again, so it would reach ServerErrorMiddleware
            # as an empty 500. A declared route answers the same failure with this JSON one.
            logger.error(f"Could not validate the token of a {status_code} response: {error!r}")
            try:
                raise_if_exc(error)
            except exceptions.ProblemException as problem:
                error = problem
            except Exception:
                error = exceptions.InternalServerError()
            return await problem_error_handler(request, error)
        if error_code := await charge_request(request, authenticated):
            return await problem_error_handler(request, rate_limited(request, error_code))
    return json_response(data=problem, pretty=request.query_params.get('pretty', 'false') == 'true',
                         status_code=status_code, content_type=ERROR_CONTENT_TYPE)


async def problem_error_handler(request: ConnexionRequest, exc: exceptions.ProblemException) -> ConnexionResponse:
    """ProblemException Error handler.
    
    Parameters
    ----------
    request : ConnexionRequest
        Incomming request.
    exc : ProblemException
        Raised exception.

    Returns
    -------
    Response
        HTTP Response returned to the client.
    """
    problem = {
        "title": exc.title if exc.title else 'Bad Request',
        "detail": exc.detail if isinstance(exc.detail, dict) else _cleanup_detail_field(exc.detail)
    }
    problem.update({"type": exc.type} if (exc.type and exc.type != 'about:blank') else {})
    problem.update(exc.ext if exc.ext else {})
    if isinstance(problem['detail'], dict):
        for field in ['status', 'type']:
            if field in problem['detail']:
                problem['detail'].pop(field)
    if 'code' in problem:
        problem['error'] = problem.pop('code')
    if not problem['detail']:
        del problem['detail']

    response = json_response(data=problem, pretty=request.query_params.get('pretty', 'false') == 'true',
                             status_code=exc.__dict__['status'], content_type=ERROR_CONTENT_TYPE)
    # A request refused by a rate limit carries the time its client has to wait (see `api.middlewares.rate_limited`)
    if headers := getattr(exc, 'headers', None):
        response.headers.update(headers)
    return response


async def content_size_handler(request: ConnexionRequest, exc: ContentSizeExceeded) -> ConnexionResponse:
    """Content size error handler.
    
    Parameters
    ----------
    request : ConnexionRequest
        Incomming request.
    exc : ContentSizeExceeded
        Raised exception.

    Returns
    -------
    Response
        Returns status code 413 if the maximum upload file size is exceeded.
    """
    # The access log records this request like any other, so without a line naming the limit an
    # operator sees a bare 413 and no way to tell which setting refused it.
    logger.warning(f"Rejected a request to {request.scope.get('path', '')}: {exc}")

    # Same body as the ceiling `CheckExpectHeaderMiddleware` answers with, so a caller sees one
    # shape for 413 whether the limit was crossed at the header or while the body was being read.
    # It is also the shape `RequestTooLargeResponse` publishes in spec.yaml.
    problem = {
        "title": "Request Entity Too Large",
        "detail": str(exc),
        "error": 413
    }
    return json_response(data=problem, pretty=request.query_params.get('pretty', 'false') == 'true',
                         status_code=413, content_type=ERROR_CONTENT_TYPE)


async def recursion_error_handler(request: ConnexionRequest, exc: RecursionError) -> ConnexionResponse:
    """ Recursion error handler.
    
    Parameters
    ----------
    request : ConnexionRequest
        Incomming request.
    exc : RecursionError
        Raised exception.

    Returns
    -------
    Response
        Returns status code 400 if the maximum recursion depth is exceeded,
            which can be caused by a too deeply nested JSON in the request body.
    """

    return build_recursion_error_response(
        pretty=request.query_params.get('pretty', 'false') == 'true'
    )


async def unicode_decode_error_handler(request: ConnexionRequest, exc: UnicodeDecodeError) -> ConnexionResponse:
    """Handler for a request body that is not valid UTF-8.

    A JSON body is decoded while it is validated, outside the controllers that answer 1911 for the
    XML operations; without this handler the decoding error surfaces as a bare 500.

    Parameters
    ----------
    request : ConnexionRequest
        Incoming request.
    exc : UnicodeDecodeError
        Raised exception.

    Returns
    -------
    Response
        Status code 400 with error 1911.
    """
    problem = {
        "title": "Bad Request",
        "detail": "Error parsing body request to UTF-8",
        "error": 1911,
    }

    return json_response(data=problem,
                         pretty=request.query_params.get('pretty', 'false') == 'true',
                         status_code=400, content_type=ERROR_CONTENT_TYPE)


async def wazuh_error_handler(request: ConnexionRequest, exc: WazuhException) -> ConnexionResponse:
    """Handler for a framework error raised outside the call that turns such errors into answers.

    Without it the error surfaces as a bare 500 that names no cause and leaves no line in the API log.

    Parameters
    ----------
    request : ConnexionRequest
        Incoming request.
    exc : WazuhException
        Raised exception.

    Returns
    -------
    Response
        The answer `raise_if_exc` gives for the same error, with its code and text.
    """
    logger.error(f'Error processing the API request: {exc.message}')
    try:
        raise_if_exc(exc)
    except exceptions.ProblemException as problem:
        return await problem_error_handler(request, problem)
