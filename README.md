# 

```bash
rm -f SQ-*.json # Remove existing reports
docker run --rm -it \
	-e SQ_URL=http://35.188.10.229:9000 \
	-e SQ_AUTH_TOKEN=<AUTH-TOKEN> \
	-e SQ_PROJECTS="^nimbus$" \
	-e SQ_ORG="accuknox" /* needed for sonarcloud.io */ \
	-v $PWD:/app/data/ \
	accuknox/sastjob:2.0.0 --report-path "/app/data/"
```

This will create a bunch of SQ-*.json files, one for every project/component found.

## Configuration

|      Env Var & Input       | Sample Value              | Description                        |
|----------------|---------------------------|------------------------------------|
| SQ_URL*        | http://35.188.10.229:9000, https://sonarcloud.io/ | SonarQube server URL               |
| SQ_AUTH_TOKEN* | squ_token                 | SonarQube user authn token         |
| SQ_PROJECTS    | "^nimbus$"                | Scan the given projects/components |
| SQ_ORG    | "accuknox"                | Required in case of sonarcloud enterprise. |
| --report-path    | /app/data/                | Path to keep the report json files |

> variables marked with '*' are mandatory configuration options

### Incomplete results

A branch's `SQ-*.json` is written only if every issue and hotspot was fetched. AccuKnox treats a finding missing from an upload as fixed, so an incomplete file would wrongly close findings.

Results count as incomplete when any of these happens:

- a page of issues or hotspots fails;
- the number fetched doesn't match SonarQube's total (for example, an analysis finished during the fetch);
- there are more than 10,000 issues or hotspots;
- an issue with no code location is missing its rule description, which AccuKnox needs to identify that issue.

If only extra details are missing (a hotspot's description, or a rule description for issues that have a code location), the file is written and a warning is logged. Failed requests are retried up to 3 times first.

Hotspots are requested with `project=<key>`, the parameter name newer SonarQube Server versions accept. If a server rejects it, as older versions and SonarCloud do, the request is retried with `projectKey=<key>`.

## Upload reports to AccuKnox Management Portal

```bash
TENANT_ID=2509
LABEL=SAST
AK_URL="cspm.demo.accuknox.com"
AK_TOK=<artifact token received from accuknox management plane>

for file in `ls -1 SQ-*.json`; do
	curl --location "https://$AK_URL/api/v1/artifact/?tenant_id=$TENANT_ID&data_type=SQ&save_to_s3=True&label_id=$LABEL" \
		 --header "Tenant-Id: $TENANT_ID" \
		 --header "Authorization: Bearer $AK_TOK" \
		 --form "file=@"$file""
done
```
