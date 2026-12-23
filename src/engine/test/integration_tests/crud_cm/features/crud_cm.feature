Feature: Resource management via cmcrud resource handlers
  The cmcrud resource API allows creating, listing, updating and deleting resources
  for a given namespace and type, validating input fields and propagating
  underlying CMStore/CrudService errors.

  Background:
    # Ensure we have a clean, user-defined namespace to work with.
    Given I have created the namespace "analytics"
    And there are no "decoder" resources in namespace "analytics"
    And there are no "integration" resources in namespace "analytics"

  # ===================================================================
  #                         SUCCESS CASES
  # ===================================================================

  Scenario: Create a decoder resource and list it
    When I send a request to create a "decoder" resource named "decoder/my_decoder/0" in namespace "analytics"
    Then the resource request should succeed
    When I request the list of "decoder" resources in namespace "analytics"
    Then the resource list request should succeed
    And the resource list should contain a resource named "decoder/my_decoder/0"

  Scenario: Update an existing decoder resource using its UUID and see the content change
    Given I have created a "decoder" resource named "decoder/my_decoder/0" in namespace "analytics"
    And I have fetched the decoder resources in namespace "analytics"
    And I have stored the UUID of the resource named "decoder/my_decoder/0"
    When I send a request to update that decoder resource with modified JSON in namespace "analytics"
    Then the resource request should succeed
    Then the updated decoder resource in namespace "analytics" should include "test.updated: true"

  Scenario: Rename a KVDB by upserting it with a new title
    # The title of an integration or KVDB is its name: upserting an existing id with another title renames it
    Given there are no "kvdb" resources in namespace "analytics"
    When I send a request to upsert a "kvdb" resource with id "4f0c2d8e-6b1a-4c7e-9f3d-2a5b8c1e7d40" titled "kv_a" in namespace "analytics"
    Then the resource request should succeed
    When I send a request to upsert a "kvdb" resource with id "4f0c2d8e-6b1a-4c7e-9f3d-2a5b8c1e7d40" titled "kv_b" in namespace "analytics"
    Then the resource request should succeed
    When I request the list of "kvdb" resources in namespace "analytics"
    Then the resource list request should succeed
    And the resource list should contain a resource with id "4f0c2d8e-6b1a-4c7e-9f3d-2a5b8c1e7d40" named "kv_b"
    And the resource list should not contain a resource named "kv_a"
    When I send a request to upsert a "kvdb" resource with id "9a7e3b51-2d4c-4e8f-b6a0-5c1d9e2f3a84" titled "kv_a" in namespace "analytics"
    Then the resource request should succeed
    When I send a request to upsert a "kvdb" resource with id "9a7e3b51-2d4c-4e8f-b6a0-5c1d9e2f3a84" titled "kv_b" in namespace "analytics"
    Then the resource request should fail
    And the resource error message should be "Failed to upsert resource of type 'kvdb' in namespace 'analytics': Resource with name 'kv_b' and type 'kvdb' already exists"
    When I request the list of "kvdb" resources in namespace "analytics"
    Then the resource list request should succeed
    And the resource list should contain a resource with id "4f0c2d8e-6b1a-4c7e-9f3d-2a5b8c1e7d40" named "kv_b"
    And the resource list should contain a resource with id "9a7e3b51-2d4c-4e8f-b6a0-5c1d9e2f3a84" named "kv_a"

  Scenario Outline: Create a decoder resource with an opaque id and list it unchanged
    # Resource identifiers are opaque to the Engine: the content ships UUIDv5 ids, and any other
    # non-empty string without control characters is accepted and stored byte by byte
    When I send a request to create a "decoder" resource with id "<id>" named "<name>" in namespace "analytics"
    Then the resource request should succeed
    When I request the list of "decoder" resources in namespace "analytics"
    Then the resource list request should succeed
    And the resource list should contain a resource with id "<id>" named "<name>"

    Examples:
      | id                                   | name                     |
      | 6093809a-6285-5cf8-9284-63bd68f796e9 | decoder/v5_decoder/0     |
      | 6093809A-6285-5CF8-9284-63BD68F796E9 | decoder/upper_decoder/0  |
      | custom/id_1                          | decoder/custom_decoder/0 |

  Scenario: Ids that only differ in case identify different resources
    When I send a request to create a "decoder" resource with id "ABC" named "decoder/upper/0" in namespace "analytics"
    Then the resource request should succeed
    When I send a request to create a "decoder" resource with id "abc" named "decoder/lower/0" in namespace "analytics"
    Then the resource request should succeed
    When I request the list of "decoder" resources in namespace "analytics"
    Then the resource list request should succeed
    And the resource list should contain a resource with id "ABC" named "decoder/upper/0"
    And the resource list should contain a resource with id "abc" named "decoder/lower/0"

  Scenario: Delete an existing decoder resource and verify it is gone
    Given I have created a "decoder" resource named "decoder/my_decoder/0" in namespace "analytics"
    And I have fetched the decoder resources in namespace "analytics"
    And I have stored the UUID of the resource named "decoder/my_decoder/0"
    When I send a request to delete the resource with that UUID in namespace "analytics"
    Then the resource request should succeed
    When I request the list of "decoder" resources in namespace "analytics"
    Then the resource list request should succeed
    And the resource list should not contain a resource named "decoder/my_decoder/0"

  # ===================================================================
  #                       VALIDATION ERRORS (CREATE)
  # ===================================================================

  Scenario: Fail to create a resource with an empty space field
    When I send a request to create a "decoder" resource named "decoder/my_decoder/0" in an empty space
    Then the resource request should fail
    And the resource error message should be "Field /space cannot be empty"

  Scenario: Fail to create a resource with an empty type field
    When I send a request to create a resource with empty type in namespace "analytics" and name "decoder/my_decoder/0"
    Then the resource request should fail
    And the resource error message should be "Field /type is required"

  Scenario: Fail to create a resource with an empty JSON content
    When I send a request to create a "decoder" resource with empty JSON in namespace "analytics"
    Then the resource request should fail
    And the resource error message should be "Field /jsonContent cannot be empty"

  Scenario: Fail to create a resource with an unsupported type
    When I send a request to create a resource with type "unknown_type" in namespace "analytics" and name "decoder/my_decoder/0"
    Then the resource request should fail
    And the resource error message should be "Unsupported value for /type"

  Scenario: Fail to create a decoder resource in a namespace that does not exist
    Given there is no namespace called "ghost"
    When I send a request to create a "decoder" resource named "decoder/my_decoder/0" in namespace "ghost"
    Then the resource request should fail
    And the resource error message should be "Failed to upsert resource of type 'decoder' in namespace 'ghost': Namespace does not exist: ghost"

  Scenario: Fail to create a decoder resource without name
    When I send a request to create a "decoder" resource without a name in namespace "analytics"
    Then the resource request should fail
    And the resource error message should be "Failed to upsert resource of type 'decoder' in namespace 'analytics': Missing or empty asset name at JSON path '/name'"

  Scenario: Fail to create a decoder resource with an invalid name
    When I send a request to create a "decoder" resource with invalid name "invalid/name" in namespace "analytics"
    Then the resource request should fail
    And the resource error message should be "Failed to upsert resource of type 'decoder' in namespace 'analytics': Asset name 'invalid/name' must have exactly 3 parts 'decoder/<name>/<version>'"

  Scenario: Fail to create a decoder resource whose id contains a control character
    When I send a request to create a "decoder" resource with an id containing a control character named "decoder/bad_id/0" in namespace "analytics"
    Then the resource request should fail
    And the resource error message should be "Failed to upsert resource of type 'decoder' in namespace 'analytics': Resource UUID at '/id' is not a valid identifier: it must be non-empty, at most 256 characters long and must not contain control characters"

  Scenario: Fail to create a decoder resource whose id is too long
    When I send a request to create a "decoder" resource with an id of 257 characters named "decoder/long_id/0" in namespace "analytics"
    Then the resource request should fail
    And the resource error message should be "Failed to upsert resource of type 'decoder' in namespace 'analytics': Resource UUID at '/id' is not a valid identifier: it must be non-empty, at most 256 characters long and must not contain control characters"

  Scenario: Fail to rename a decoder by upserting it with its id and another name
    # A decoder is upserted by name: another name with an existing id is a new decoder whose id is taken
    When I send a request to create a "decoder" resource with id "c3e8a1f2-7b4d-4a6e-8d2c-1f9b5e7a3c60" named "decoder/rename_src/0" in namespace "analytics"
    Then the resource request should succeed
    When I send a request to create a "decoder" resource with id "c3e8a1f2-7b4d-4a6e-8d2c-1f9b5e7a3c60" named "decoder/rename_dst/0" in namespace "analytics"
    Then the resource request should fail
    And the resource error message should be "Failed to upsert resource of type 'decoder' in namespace 'analytics': Resource with UUID 'c3e8a1f2-7b4d-4a6e-8d2c-1f9b5e7a3c60' already exists"
    When I request the list of "decoder" resources in namespace "analytics"
    Then the resource list request should succeed
    And the resource list should contain a resource with id "c3e8a1f2-7b4d-4a6e-8d2c-1f9b5e7a3c60" named "decoder/rename_src/0"
    And the resource list should not contain a resource named "decoder/rename_dst/0"

  # ===================================================================
  #                       VALIDATION ERRORS (DELETE)
  # ===================================================================

  Scenario: Fail to delete a resource with an empty space field
    When I send a request to delete a resource with empty space and UUID "some-uuid"
    Then the resource request should fail
    And the resource error message should be "Field /space cannot be empty"

  Scenario: Fail to delete a resource with an empty UUID field
    When I send a request to delete a resource with empty UUID in namespace "analytics"
    Then the resource request should fail
    And the resource error message should be "Field /uuid cannot be empty"

  Scenario: Fail to delete a resource with a UUID field containing a control character
    When I send a request to delete a resource with a UUID containing a control character in namespace "analytics"
    Then the resource request should fail
    And the resource error message should be "Field /uuid is not a valid identifier"

  Scenario: Fail to delete a resource with a non-existing UUID in an existing namespace
    When I send a request to delete a resource with UUID "non-existing-uuid" in namespace "analytics"
    Then the resource request should fail
    And the resource error message should start with "Failed to delete resource with UUID 'non-existing-uuid' in namespace 'analytics':"

  Scenario: Fail to delete a resource in a namespace that does not exist
    Given there is no namespace called "ghost"
    When I send a request to delete a resource with UUID "non-existing-uuid" in namespace "ghost"
    Then the resource request should fail
    And the resource error message should be "Failed to delete resource with UUID 'non-existing-uuid' in namespace 'ghost': Namespace does not exist: ghost"

  # ===================================================================
  #                         POLICY HANDLERS (SUCCESS)
  # ===================================================================

  Scenario: Successfully upsert and delete a policy
    Given I have prepared a valid integration and decoders for policies in namespace "analytics"
    When I send a request to upsert a valid policy in namespace "analytics"
    Then the policy request should succeed
    When I send a request to delete a policy in namespace "analytics"
    Then the policy request should succeed

  # ===================================================================
  #                         POLICY HANDLERS (ERRORS)
  # ===================================================================

  Scenario: Fail to upsert a policy with an empty space field
    When I send a request to upsert a policy in an empty space with valid policy JSON
    Then the policy request should fail
    And the policy error message should be "Field /space cannot be empty"

  Scenario: Fail to upsert a policy with an empty JSON content
    When I send a request to upsert a policy in namespace "analytics" with empty policy JSON
    Then the policy request should fail
    And the policy error message should be "Field /jsonContent cannot be empty"

  Scenario: Fail to upsert a policy in a namespace that does not exist
    Given there is no namespace called "ghost"
    When I send a request to upsert a policy in namespace "ghost" with valid policy JSON
    Then the policy request should fail
    And the policy error message should start with "Failed to upsert policy in namespace 'ghost':"

  Scenario: Fail to upsert a policy missing the integrations array
    When I send a request to upsert a policy in namespace "analytics" with JSON missing the integrations array
    Then the policy request should fail
    And the policy error message should be "Failed to upsert policy in namespace 'analytics': Policy JSON must have an 'integrations' array"

  Scenario: Fail to upsert a policy with an invalid root decoder id
    When I send a request to upsert a policy in namespace "analytics" with JSON having an invalid root decoder
    Then the policy request should fail
    And the policy error message should be "Failed to upsert policy in namespace 'analytics': Resource with UUID '00000000-0000-0000-0000-000000000001' does not exist"

  Scenario: Fail to upsert a policy whose root decoder id contains a control character
    When I send a request to upsert a policy in namespace "analytics" with JSON having a root decoder containing a control character
    Then the policy request should fail
    And the policy error message should be "Failed to upsert policy in namespace 'analytics': Policy root decoder is not a valid identifier: it must be non-empty, at most 256 characters long and must not contain control characters"

  Scenario: Fail to delete a policy with an empty space field
    When I send a request to delete a policy in an empty space
    Then the policy request should fail
    And the policy error message should be "Field /space cannot be empty"

  Scenario: Fail to delete a policy in a namespace that does not exist
    Given there is no namespace called "ghost"
    When I send a request to delete a policy in namespace "ghost"
    Then the policy request should fail
    And the policy error message should start with "Failed to delete policy in namespace 'ghost':"
