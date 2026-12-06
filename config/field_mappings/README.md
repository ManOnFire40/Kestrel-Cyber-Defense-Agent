# Field mappings

One pySigma processing pipeline per SIEM instance, named `<connector id>.yml`,
for example `splunk-prod.yml`. It maps Sigma field names to yours.

Example for a Splunk with Sysmon data in a custom index:

```yaml
name: splunk-prod mapping
priority: 100
transformations:
  - id: index
    type: add_condition
    conditions:
      index: sysmon
    rule_conditions:
      - type: logsource
        category: process_creation
  - id: fields
    type: field_name_mapping
    mapping:
      Image: process_path
      CommandLine: process
      ParentImage: parent_process_path
```
