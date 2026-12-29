# Copyright (C) Wazuh Inc.
# Created by Wazuh, Inc. <info@wazuh.com>.
# This program is free software; you can redistribute it and/or modify it under the terms of GPLv2

import socket
import sqlite3
import sys

try:
    import boto3
except ImportError:
    print('ERROR: boto3 module is required.')
    sys.exit(4)

import aws_tools
import configparser
import contextlib
import copy
import gzip
import inspect
import io
import json
import operator
import re
import zipfile
import zlib

from botocore import config, credentials, exceptions
from botocore.session import get_session
from datetime import datetime
from datetime import timezone
from os import path

sys.path.insert(0, path.dirname(path.dirname(path.abspath(__file__))))
import utils

DEPRECATED_TABLES = {'log_progress', 'trail_progress'}
DEFAULT_GOV_REGIONS = {'us-gov-east-1', 'us-gov-west-1'}
SERVICES_REQUIRING_REGION = {'inspector', 'inspector2', 'cloudwatchlogs', 'ec2'}
WAZUH_DEFAULT_RETRY_CONFIGURATION = {aws_tools.RETRY_ATTEMPTS_KEY: 10, aws_tools.RETRY_MODE_BOTO_KEY: 'standard'}
MESSAGE_HEADER = "1:Wazuh-AWS:"
# botocore's default refresh windows (seconds before expiration), too wide for sessions of 900 seconds
ROLE_SESSION_ADVISORY_REFRESH = 15 * 60
ROLE_SESSION_MANDATORY_REFRESH = 10 * 60
# botocore takes the refresh windows as arguments since 1.34.0
REFRESH_WINDOWS_AS_ARGUMENTS = 'advisory_timeout' in inspect.signature(
    credentials.RefreshableCredentials.create_from_metadata).parameters
EXPIRED_TOKEN_ERROR_CODES = {'ExpiredToken', 'ExpiredTokenException'}
# Largest object, and largest decompressed content of an object, that is processed. Four times the largest buffer
# of Amazon Data Firehose (128 MiB, before compression), as AWS documents no maximum for most log sources
MAX_OBJECT_SIZE = 512 * 1024 * 1024
OBJECT_READ_CHUNK_SIZE = 1024 * 1024


class ObjectTooLargeError(OSError):
    """An object, or its decompressed content, is larger than MAX_OBJECT_SIZE."""


class SizeLimitedReader(io.BufferedIOBase):
    """Binary stream that raises ObjectTooLargeError once more than a given number of bytes is read from a stream.

    The limit applies to the position in the stream, so rewinding it to read it again is not counted twice.
    """

    def __init__(self, stream, limit: int):
        super().__init__()
        self._stream = stream
        self._limit = limit
        self._position = 0

    def _counted(self, data: bytes) -> bytes:
        self._position += len(data)
        if self._position > self._limit:
            raise ObjectTooLargeError(f'its decompressed content is larger than {self._limit} bytes')
        return data

    def _bounded(self, size: int) -> int:
        # Never ask the stream for more than one byte past the limit
        return min(size, self._limit - self._position + 1)

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if size is not None and size >= 0:
            return self._counted(self._stream.read(self._bounded(size)))
        chunks = []
        while True:
            chunk = self.read1(OBJECT_READ_CHUNK_SIZE)
            if len(chunk) == 0:
                return b''.join(chunks)
            chunks.append(chunk)

    def read1(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = OBJECT_READ_CHUNK_SIZE
        return self._counted(self._stream.read1(self._bounded(size)))

    def seekable(self) -> bool:
        return self._stream.seekable()

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        self._position = self._stream.seek(offset, whence)
        return self._position

    def tell(self) -> int:
        return self._position

    def close(self) -> None:
        try:
            self._stream.close()
        finally:
            super().close()


class RoleCredentials(credentials.RefreshableCredentials):
    """Credentials of an assumed role, which botocore refreshes before a request once they are close to expiring.

    They are also refreshed when AWS refuses the current token as expired before that (e.g. if the local clock is
    behind AWS's).
    """
    refused = False

    @classmethod
    def assume(cls, sts_client, assume_role_kwargs: dict) -> 'RoleCredentials':
        """Assume the role and return its refreshable credentials, with refresh windows scaled to its session.

        Parameters
        ----------
        sts_client : botocore.client.STS
            Client used to assume the role, now and on every refresh.
        assume_role_kwargs : dict
            Arguments of the AssumeRole call.

        Returns
        -------
        RoleCredentials
            Credentials of the role session.
        """
        def assume_role() -> dict:
            sts_credentials = sts_client.assume_role(**assume_role_kwargs)['Credentials']
            return {'access_key': sts_credentials['AccessKeyId'],
                    'secret_key': sts_credentials['SecretAccessKey'],
                    'token': sts_credentials['SessionToken'],
                    'expiry_time': sts_credentials['Expiration'].isoformat()}

        def refresh() -> dict:
            aws_tools.debug(f"+++ Refreshing the session of the role '{assume_role_kwargs['RoleArn']}'", 2)
            metadata = assume_role()
            instance.refused = False
            return metadata

        metadata = assume_role()
        expiration = datetime.fromisoformat(metadata['expiry_time'])
        session_duration = int((expiration - datetime.now(timezone.utc)).total_seconds())
        windows = {'advisory_timeout': min(ROLE_SESSION_ADVISORY_REFRESH, session_duration // 3),
                   'mandatory_timeout': min(ROLE_SESSION_MANDATORY_REFRESH, session_duration // 6)}
        if REFRESH_WINDOWS_AS_ARGUMENTS:
            instance = cls.create_from_metadata(metadata=metadata, refresh_using=refresh, method='assume-role',
                                                **windows)
        else:
            instance = cls.create_from_metadata(metadata=metadata, refresh_using=refresh, method='assume-role')
            instance._advisory_refresh_timeout = windows['advisory_timeout']
            instance._mandatory_refresh_timeout = windows['mandatory_timeout']
        return instance

    def refresh_needed(self, refresh_in=None) -> bool:
        return self.refused or super().refresh_needed(refresh_in)

    def retry_on_expired_token(self, response, request_dict: dict, **kwargs):
        """botocore 'needs-retry' handler that retries once a request refused for an expired token, after refreshing
        the credentials.

        Returns
        -------
        int or None
            Seconds to wait before retrying the request, None to let the other handlers decide.
        """
        if response is None or response[1].get('Error', {}).get('Code') not in EXPIRED_TOKEN_ERROR_CODES \
                or request_dict['context'].get('role_session_refreshed'):
            return None
        request_dict['context']['role_session_refreshed'] = True
        self.refused = True
        aws_tools.debug('+++ The role session expired before it was refreshed. Retrying the request', 1)
        return 0


class WazuhIntegration:
    """
    Class with common methods.
    :param access_key: AWS access key id.
    :param secret_key: AWS secret access key.
    :param profile: AWS profile.
    :param iam_role_arn: IAM Role.
    :param service_name: Name of the service (s3 for services which stores logs in buckets).
    :param region: Region of service.
    :param iam_role_duration: The desired duration of the session that is going to be assumed.
    :param external_id: AWS external ID for IAM Role assumption.
    :param skip_on_error: Whether to continue processing logs or stop when an error takes place.
    """

    def __init__(self, access_key, secret_key, profile, iam_role_arn, service_name=None, region=None,
                 discard_field=None, discard_regex=None, sts_endpoint=None,
                 service_endpoint=None, iam_role_duration=None, external_id=None, skip_on_error=False):

        self.skip_on_error = skip_on_error
        self.wazuh_path = utils.find_wazuh_path()
        self.wazuh_version = utils.get_wazuh_version()
        self.wazuh_queue = path.join(self.wazuh_path, "queue", "sockets", "queue")
        self.wazuh_wodle = path.join(self.wazuh_path, "wodles", "aws")

        self.connection_config = self.default_config(profile=profile)
        self.client = self.get_client(access_key=access_key,
                                      secret_key=secret_key,
                                      profile=profile,
                                      iam_role_arn=iam_role_arn,
                                      service_name=service_name,
                                      region=region,
                                      sts_endpoint=sts_endpoint,
                                      service_endpoint=service_endpoint,
                                      iam_role_duration=iam_role_duration,
                                      external_id=external_id
                                      )

        self.discard_field = discard_field
        self.discard_regex = re.compile(discard_regex) if discard_regex is not None else None
        # to fetch logs using this date if no only_logs_after value was provided on the first execution
        self.default_date = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0, tzinfo=timezone.utc)

    @staticmethod
    def default_config(profile: str) -> dict:
        """Set the parameters found in user config file as a default configuration for client.

        This method is called when Wazuh Integration is instantiated and sets a default config using .aws/config file
        using the profile received from parameter.

        If .aws/config file exist the file is retrieved and read to check for the existence of retry parameters mode and
        max attempts if they exist and empty dictionary is returned and config is handled by botocore but if they don't
        exist a botocore Config object is created and default configuration is set using user config for received
        profile and retries parameters are set to avoid a throttling exception.

        Parameters
        ----------
        profile : string
                AWS profile configuration to use.

        Returns
        -------
        dict
            Configuration dictionary.

        Raises
        ------
        KeyError
            KeyError when there is no region in user config file.

        ValueError
            ValueError when there is an error parsing config file.

        NoSectionError
            configparser error when given profile does not exist in user config file.
        """
        args = {}

        if path.exists(aws_tools.DEFAULT_AWS_CONFIG_PATH):
            # Create boto Config object
            args['config'] = config.Config()

            # Get User Aws Config
            aws_config = aws_tools.get_aws_config_params()

            # Set profile
            if profile is not None:
                if profile not in aws_config.sections():
                    profile = f"profile {profile}"
            else:
                profile = 'default'

            try:
                # Get profile config dictionary
                profile_config = {option: aws_config.get(profile, option) for option in aws_config.options(profile)}
                region = profile_config.get('region')
                if region is not None:
                    args['region_name'] = region
                    aws_tools.debug(f"+++ Region '{region}' added to the configuration", 2)
                else:
                    aws_tools.debug(f"+++ No 'region' found in profile '{profile}'", 2)

            except configparser.NoSectionError:
                aws_tools.error(f"No profile named: '{profile}' was found in the user config file")
                aws_tools.debug(
                    f"The region for '{profile}' must be specified in "
                    f"'~/.aws/config' under the '[{profile}]' section.", 2)
                sys.exit(23)

            # Map Primary Botocore Config parameters with profile config file
            try:
                # Checks for retries config in profile config and sets it if not found to avoid throttling exception
                if aws_tools.RETRY_ATTEMPTS_KEY in profile_config \
                        or aws_tools.RETRY_MODE_CONFIG_KEY in profile_config:
                    retries = {
                        aws_tools.RETRY_ATTEMPTS_KEY: int(profile_config.get(aws_tools.RETRY_ATTEMPTS_KEY, 10)),
                        aws_tools.RETRY_MODE_BOTO_KEY: profile_config.get(aws_tools.RETRY_MODE_CONFIG_KEY, 'standard')
                    }
                    aws_tools.debug(
                        f"Retries parameters found in user profile. Using profile '{profile}' retries configuration",
                        2)

                else:
                    # Set retry config
                    retries = copy.deepcopy(WAZUH_DEFAULT_RETRY_CONFIGURATION)
                    aws_tools.debug(
                        "No retries configuration found in profile config. Generating default configuration for "
                        f"retries: mode: {retries['mode']} - max_attempts: {retries['max_attempts']}",
                        2)

                args['config'].retries = retries

                # Set signature version
                signature_version = profile_config.get('signature_version', 's3v4')
                args['config'].signature_version = signature_version

                # Set profile dictionaries configuration
                aws_tools.set_profile_dict_config(boto_config=args,
                                                  profile=profile,
                                                  profile_config=profile_config)

            except aws_tools.ProxyConfigError as exc:
                aws_tools.error(str(exc))
                sys.exit(17)
            except (KeyError, ValueError):
                aws_tools.error('Invalid key or value found in config')
                sys.exit(17)

            aws_tools.debug(f"Created Config object using profile: '{profile}' configuration", 2)

        else:
            # Set retries parameters to avoid a throttling exception
            args['config'] = config.Config(retries=copy.deepcopy(WAZUH_DEFAULT_RETRY_CONFIGURATION))
            aws_tools.debug(
                f"Generating default configuration for retries: {aws_tools.RETRY_MODE_BOTO_KEY} "
                f"{args['config'].retries[aws_tools.RETRY_MODE_BOTO_KEY]} - "
                f"{aws_tools.RETRY_ATTEMPTS_KEY} {args['config'].retries[aws_tools.RETRY_ATTEMPTS_KEY]}",
                2)

        return args

    def get_client(self, access_key, secret_key, profile, iam_role_arn, service_name, region=None,
                   sts_endpoint=None, service_endpoint=None, iam_role_duration=None, external_id=None):
        conn_args = {}

        if access_key is not None and secret_key is not None:
            print(aws_tools.DEPRECATED_MESSAGE.format(name="access_key and secret_key", release="4.4",
                                                      url=aws_tools.CREDENTIALS_URL))
            conn_args['aws_access_key_id'] = access_key
            conn_args['aws_secret_access_key'] = secret_key

        if profile is not None:
            conn_args['profile_name'] = profile

            # set region name
        if region and service_name in SERVICES_REQUIRING_REGION:
            conn_args['region_name'] = region
        else:
            # it is necessary to set region_name for GovCloud regions
            conn_args['region_name'] = region if region in DEFAULT_GOV_REGIONS else None

        boto_session = boto3.Session(**conn_args)
        service_name = "logs" if service_name == "cloudwatchlogs" else service_name
        # If using a role, create session using that
        try:
            if iam_role_arn:

                sts_client = boto_session.client(service_name='sts', endpoint_url=sts_endpoint,
                                                 **self.connection_config)
                assume_role_kwargs = {'RoleArn': iam_role_arn, 'RoleSessionName': 'WazuhLogParsing'}
                if external_id:
                    assume_role_kwargs['ExternalId'] = external_id

                if iam_role_duration is not None:
                    assume_role_kwargs['DurationSeconds'] = iam_role_duration

                role_credentials = RoleCredentials.assume(sts_client, assume_role_kwargs)
                # boto3.Session only takes static credentials: set the refreshable ones in its botocore session
                botocore_session = get_session()
                botocore_session._credentials = role_credentials
                sts_session = boto3.Session(botocore_session=botocore_session,
                                            region_name=conn_args.get('region_name'))

                client = sts_session.client(service_name=service_name, endpoint_url=service_endpoint,
                                            **self.connection_config)
                client.meta.events.register('needs-retry', role_credentials.retry_on_expired_token)
            else:
                client = boto_session.client(service_name=service_name, endpoint_url=service_endpoint,
                                             **self.connection_config)

        except (exceptions.ClientError, exceptions.NoCredentialsError) as e:
            aws_tools.error("Access error: {}".format(e))
            sys.exit(3)
        return client

    def get_sts_client(self, access_key, secret_key, profile=None):
        conn_args = {}

        if access_key is not None and secret_key is not None:
            conn_args['aws_access_key_id'] = access_key
            conn_args['aws_secret_access_key'] = secret_key
        elif profile is not None:
            conn_args['profile_name'] = profile

        boto_session = boto3.Session(**conn_args)
        try:
            sts_client = boto_session.client(service_name='sts', **self.connection_config)
        except Exception as e:
            aws_tools.error("Error getting STS client: {}".format(e))
            sys.exit(3)

        return sts_client

    def event_should_be_skipped(self, event_):
        def _check_recursive(json_item=None, nested_field: str = '', regex: str = ''):
            field_list = nested_field.split('.', 1)
            try:
                expression_to_evaluate = json_item[field_list[0]]
            except TypeError:
                if isinstance(json_item, list):
                    return any(_check_recursive(i, field_list[0], regex=regex) for i in json_item)
                return False
            except KeyError:
                return False
            if len(field_list) == 1:
                def check_regex(exp):
                    try:
                        return re.match(regex, exp) is not None
                    except TypeError:
                        return isinstance(exp, list) and any(check_regex(ex) for ex in exp)

                return check_regex(expression_to_evaluate)
            return _check_recursive(expression_to_evaluate, field_list[1], regex=regex)

        try:
            return self.discard_field and self.discard_regex \
                and _check_recursive(event_, nested_field=self.discard_field, regex=self.discard_regex)
        except RecursionError:
            # Nested too deeply to check: keep the event, as when the field cannot be found
            return False

    def text_event_should_be_skipped(self, text: str) -> bool:
        """Check whether a plain-text event matches the configured discard regex.

        Parameters
        ----------
        text : str
            The plain-text event.

        Returns
        -------
        bool
            True only when a discard regex is configured and it matches the event.
        """
        return self.discard_regex is not None and self.discard_regex.match(text) is not None

    def send_msg(self, msg, dump_json=True):
        """
        Sends an AWS event to the Wazuh Queue

        :param msg: JSON message to be sent.
        :param dump_json: If json.dumps should be applied to the msg
        """
        try:
            json_msg = json.dumps(msg, default=str)
            aws_tools.debug(json_msg, 3)
            s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            s.connect(self.wazuh_queue)
            encoded_msg = f"{MESSAGE_HEADER}{json_msg if dump_json else msg}".encode()
            # Logs warning if event is bigger than max size
            if len(encoded_msg) > utils.MAX_EVENT_SIZE:
                aws_tools.debug(f"Event size exceeds the maximum allowed limit of {utils.MAX_EVENT_SIZE} bytes.", 1)
            s.send(encoded_msg)
            s.close()
        except socket.error as e:
            if e.errno == 111:
                aws_tools.error("Wazuh must be running.")
                sys.exit(11)
            elif e.errno == 90:
                aws_tools.error("Message too long to send to Wazuh.  Skipping message...")
                aws_tools.debug('+++ ERROR: Message longer than buffer socket for Wazuh. Consider increasing rmem_max. '
                                'Skipping message...', 1)
            else:
                aws_tools.error("Error sending message to wazuh: {}".format(e))
                sys.exit(13)
        except Exception as e:
            aws_tools.error("Error sending message to wazuh: {}".format(e))
            sys.exit(13)

    def get_object_content(self, bucket: str, log_key: str) -> bytes:
        """Download an object, reading at most MAX_OBJECT_SIZE bytes of it.

        Parameters
        ----------
        bucket : str
            Path of the bucket to get the object from.
        log_key : str
            Key of the object.

        Returns
        -------
        bytes
            Content of the object.

        Raises
        ------
        ObjectTooLargeError
            If the object is larger than MAX_OBJECT_SIZE.
        """
        response = self.client.get_object(Bucket=bucket, Key=log_key)
        body = response['Body']
        error = ObjectTooLargeError(f'its size is larger than {MAX_OBJECT_SIZE} bytes')
        content_length = response.get('ContentLength')
        if isinstance(content_length, int) and content_length > MAX_OBJECT_SIZE:
            body.close()
            raise error
        # getvalue() hands over the buffer without a copy, unlike joining a list of chunks
        content = io.BytesIO()
        while True:
            chunk = body.read(OBJECT_READ_CHUNK_SIZE)
            if len(chunk) == 0:
                return content.getvalue()
            if content.tell() + len(chunk) > MAX_OBJECT_SIZE:
                body.close()
                raise error
            content.write(chunk)

    @contextlib.contextmanager
    def decompress_file(self, bucket: str, log_key: str):
        """Method that returns a file stored in a bucket decompressing it if necessary.

        There is no separate corruption pre-check: gzip/zip corruption is instead caught around
        the caller's own read of the yielded object (its "with" block), so a stream too large or
        too corrupted to use is only ever decompressed once, not once to validate and discarded,
        then again for real. After logging, the handlers re-raise, so the caller still sees the
        error (e.g. get_log_file() sends its error event under skip_on_error); with skip_on_error
        off the process exits with code 8 first.

        Parameters
        ----------
        bucket : str
            Path of the bucket to get the log file from.
        log_key : str
            Name of the file that should be returned.

        Yields
        ------
        file_object
            Decompressed (or raw) object, ready to be read by the caller.
        """
        raw_object = io.BytesIO(self.get_object_content(bucket, log_key))
        try:
            if log_key[-3:] == '.gz':
                with gzip.open(filename=raw_object, mode='rb') as gzip_file, \
                        io.TextIOWrapper(SizeLimitedReader(gzip_file, MAX_OBJECT_SIZE)) as f:
                    yield f
            elif log_key[-4:] == '.zip':
                with zipfile.ZipFile(raw_object, compression=zipfile.ZIP_DEFLATED) as zipfile_object, \
                        io.TextIOWrapper(SizeLimitedReader(zipfile_object.open(zipfile_object.namelist()[0]),
                                                           MAX_OBJECT_SIZE)) as f:
                    yield f
            elif log_key[-7:] == '.snappy':
                aws_tools.error(f"Couldn't decompress the {log_key!r} file, snappy compression is not supported.")
                if not self.skip_on_error:
                    sys.exit(8)
            else:
                with io.TextIOWrapper(raw_object) as f:
                    yield f
        except (gzip.BadGzipFile, zlib.error, TypeError):
            aws_tools.error('Invalid gzip file received.')
            if not self.skip_on_error:
                sys.exit(8)
            raise
        except zipfile.BadZipFile:
            aws_tools.error('Invalid zip file received.')
            if not self.skip_on_error:
                sys.exit(8)
            raise


class WazuhAWSDatabase(WazuhIntegration):
    """
    Class with methods for buckets or services instances using db files
    :param db_name: Database name when instantiating buckets or services
    :param access_key: AWS access key id
    :param secret_key: AWS secret access key
    :param profile: AWS profile
    :param iam_role_arn: IAM Role
    :param db_name: Name of the database file
    :param service_name: Name of the service (s3 for services which stores logs in buckets)
    :param region: Region of service
    :param iam_role_duration: The desired duration of the session that is going to be assumed.
    :param external_id: AWS external ID for IAM Role assumption
    """
    def __init__(self, access_key, secret_key, profile, iam_role_arn, db_name,
                 service_name=None, region=None, discard_field=None,
                 discard_regex=None, sts_endpoint=None, service_endpoint=None, iam_role_duration=None,
                 external_id=None, skip_on_error=False):
        # SQL queries
        self.sql_find_table_names = """
                    SELECT
                        tbl_name
                    FROM
                        sqlite_master
                    WHERE
                        type='table';"""

        self.sql_db_optimize = "PRAGMA optimize;"

        self.sql_create_metadata_table = """
                    CREATE TABLE metadata (
                        key 'text' NOT NULL,
                        value 'text' NOT NULL,
                        PRIMARY KEY (key, value));
                    """

        self.sql_get_metadata_version = """
                    SELECT
                        value
                    FROM
                        metadata
                    WHERE
                        key='version';
                    """

        self.sql_find_table = """
                    SELECT
                        tbl_name
                    FROM
                        sqlite_master
                    WHERE
                        type='table' AND
                        name=:name;
                    """

        self.sql_insert_version_metadata = """
                    INSERT INTO metadata (
                        key,
                        value)
                    VALUES (
                        'version',
                        :wazuh_version);"""

        self.sql_update_version_metadata = """
                    UPDATE
                        metadata
                    SET
                        value=:wazuh_version
                    WHERE
                        key='version';
                    """

        self.sql_drop_table = "DROP TABLE {table_name};"

        WazuhIntegration.__init__(self, service_name=service_name,
                                  access_key=access_key,
                                  secret_key=secret_key, profile=profile,
                                  iam_role_arn=iam_role_arn, region=region,
                                  discard_field=discard_field, discard_regex=discard_regex,
                                  sts_endpoint=sts_endpoint, service_endpoint=service_endpoint,
                                  iam_role_duration=iam_role_duration, external_id=external_id,
                                  skip_on_error=skip_on_error)

        # db_name is an instance variable of subclass
        self.db_path = "{0}/{1}.db".format(self.wazuh_wodle, db_name)
        self.db_connector = sqlite3.connect(self.db_path)
        self.db_cursor = self.db_connector.cursor()
        self.check_metadata_version()

    def create_table(self, sql_create_table):
        """
        :param sql_create_table: SQL query to create the table
        """
        try:
            aws_tools.debug('+++ Table does not exist; create', 1)
            self.db_cursor.execute(sql_create_table)
        except Exception as e:
            aws_tools.error("Unable to create SQLite DB: {}".format(e))
            sys.exit(6)

    def init_db(self, sql_create_table):
        """
        :param sql_create_table: SQL query to create the table
        """
        try:
            tables = set(map(operator.itemgetter(0), self.db_cursor.execute(self.sql_find_table_names)))
        except Exception as e:
            aws_tools.error("Unexpected error accessing SQLite DB: {}".format(e))
            sys.exit(5)
        # if table does not exist, create a new table
        if self.db_table_name not in tables:
            self.create_table(sql_create_table)

    def close_db(self):
        self.db_connector.commit()
        self.db_cursor.execute(self.sql_db_optimize)
        self.db_connector.close()

    def check_metadata_version(self):
        try:
            if self.db_cursor.execute(self.sql_find_table, {'name': 'metadata'}).fetchone():
                # The table does not exist; update existing metadata value, if required
                try:
                    metadata_version = self.db_cursor.execute(self.sql_get_metadata_version).fetchone()[0]
                    if metadata_version != self.wazuh_version:
                        self.db_cursor.execute(self.sql_update_version_metadata, {'wazuh_version': self.wazuh_version})
                except (sqlite3.IntegrityError, sqlite3.OperationalError, sqlite3.Error) as err:
                    aws_tools.error(f'Error attempting to update the metadata table: {err}')
                    sys.exit(5)
            else:
                # The table does not exist; create it and insert the metadata value
                try:
                    self.db_cursor.execute(self.sql_create_metadata_table)
                    self.db_cursor.execute(self.sql_insert_version_metadata, {'wazuh_version': self.wazuh_version})
                    self.delete_deprecated_tables()
                except (sqlite3.IntegrityError, sqlite3.OperationalError, sqlite3.Error) as err:
                    aws_tools.error(f'Error attempting to create the metadata table: {err}')
                    sys.exit(5)
            self.db_connector.commit()
        except (sqlite3.IntegrityError, sqlite3.OperationalError, sqlite3.Error) as err:
            aws_tools.error(f'Error attempting to operate with the {self.db_path} database: {err}')
            sys.exit(5)

    def delete_deprecated_tables(self):
        tables = set([t[0] for t in self.db_cursor.execute(self.sql_find_table_names).fetchall()])
        for table in tables.intersection(DEPRECATED_TABLES):
            aws_tools.debug(f"Removing deprecated '{table} 'table from {self.db_path}", 2)
            self.db_cursor.execute(self.sql_drop_table.format(table_name=table))
