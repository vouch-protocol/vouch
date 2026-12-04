# VerifyResponse

Response body for POST /verify.  ``signer_identity`` is set only when the identity is verified (a Vouch Protocol credential from the DID ties it to the image). An identity that is only written in the manifest comes back as ``claimed_identity``, with ``identity_error`` saying why it is not verified.

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**is_valid** | **bool** |  | 
**signer_identity** | **Dict[str, object]** |  | [optional] 
**identity_verified** | **bool** |  | [optional] [default to False]
**claimed_identity** | **Dict[str, object]** |  | [optional] 
**identity_error** | **str** |  | [optional] 
**validation_state** | **str** |  | [optional] 
**title** | **str** |  | [optional] 
**signed_at** | **str** |  | [optional] 
**claim_generator** | **str** |  | [optional] 
**identity_version** | **int** |  | [optional] 
**unverified_fields** | **List[str]** | Manifest fields (title, claim_generator, signed_at) no verified identity covers | [optional] 
**warnings** | **List[str]** | Notes on a verified identity, such as what an older identity format does not cover | [optional] 
**error** | **str** |  | [optional] 

## Example

```python
from vouch_api_client.models.verify_response import VerifyResponse

# TODO update the JSON string below
json = "{}"
# create an instance of VerifyResponse from a JSON string
verify_response_instance = VerifyResponse.from_json(json)
# print the JSON string representation of the object
print(VerifyResponse.to_json())

# convert the object into a dict
verify_response_dict = verify_response_instance.to_dict()
# create an instance of VerifyResponse from a dict
verify_response_from_dict = VerifyResponse.from_dict(verify_response_dict)
```
[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


