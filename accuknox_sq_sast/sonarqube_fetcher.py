import asyncio
import re
from accuknox_sq_sast.utils.logger import Logger
import aiohttp
from tqdm import tqdm
import json
import urllib.parse
import os
import traceback

PAGE_SIZE = 500
# SonarQube search APIs return at most 10,000 results (20 pages of 500).
MAX_RESULTS = 10000
MAX_ATTEMPTS = 3
# Rate limiting and temporary server errors; anything else will not get better on retry.
RETRY_STATUSES = {429, 500, 502, 503, 504}


class SonarQubeFetcher:
    def __init__(self, sq_url, auth_token, sq_projects=".*", sq_org="", report_path=""):
        self.sq_url = sq_url.rstrip('/')
        self.auth_token = auth_token
        self.sq_projects = sq_projects
        self.sq_org = sq_org
        self.report_path = report_path
        self.pbar = None

    async def _request(self, session, api, params):
        """
        GET a SonarQube API, retrying network errors, rate limiting and 5xx.
        Returns (data, error, status): data is None when the request failed.
        """
        if self.pbar is None:
            self.pbar = tqdm(desc="API Calls")

        auth = aiohttp.BasicAuth(self.auth_token, '')
        error, status = None, None
        for attempt in range(1, MAX_ATTEMPTS + 1):
            self.pbar.update(1)
            try:
                async with session.get(api, params=params, auth=auth) as response:
                    status = response.status
                    if status == 200:
                        data = await response.json()
                        if "errors" in data:
                            return None, data['errors'][0]['msg'], status
                        return data, None, status
                    error = await self._describe_error(response)
                    if status not in RETRY_STATUSES:
                        return None, error, status
            except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
                error, status = f"{type(e).__name__}: {e}", None
            if attempt < MAX_ATTEMPTS:
                await asyncio.sleep(attempt)
        return None, error, status

    @staticmethod
    async def _describe_error(response):
        if response.status == 401:
            return "HTTP 401: SonarQube authentication error, check the token"
        if response.status == 403:
            return "HTTP 403: the token has no permission to browse this project"
        try:
            body = await response.json(content_type=None)
            return f"HTTP {response.status}: {body['errors'][0]['msg']}"
        except (ValueError, KeyError, IndexError, TypeError, aiohttp.ClientError):
            return f"HTTP {response.status}"

    async def _async_sq_api(self, session, api, params):
        data, error, status = await self._request(session, api, params)
        if data is None:
            Logger.get_logger().error(f"SonarQube API error on {api.replace(self.sq_url, '')}: {error}")
        return data

    async def _fetch_all_pages(self, session, api, params, field, project_key, first_page):
        """
        Fetch the remaining pages of a search whose first page is given.
        Returns (items, error): error says why the list is incomplete, or is None.
        """
        total = first_page.get("paging", {}).get("total", first_page.get("total", 0))
        if total > MAX_RESULTS:
            return [], f"{total} found, but SonarQube returns at most {MAX_RESULTS}"

        page_count = (total + PAGE_SIZE - 1) // PAGE_SIZE
        tasks = [self._async_sq_api(session, api, {**params, "p": p}) for p in range(2, page_count + 1)]
        pages = [first_page] + await asyncio.gather(*tasks)

        # Keyed by SonarQube key: if results shift between pages (an analysis
        # finished mid-fetch), one finding can repeat while another is skipped.
        items = {}
        for number, page in enumerate(pages, start=1):
            if page is None:
                return [], f"page {number} of {page_count} failed"
            for item in page.get(field, []):
                if item.get("project", project_key) != project_key:
                    return [], f"SonarQube returned {field} of another project ({item.get('project')})"
                items[item["key"]] = item

        if len(items) != total:
            return [], f"fetched {len(items)} of {total}; the results changed during the fetch, try again"
        return list(items.values()), None

    async def _get_issue_list(self, session, key, branch):
        api = f"{self.sq_url}/api/issues/search"
        params = {"componentKeys": key, "ps": PAGE_SIZE, "p": 1, "additionalFields": "comments", "resolved": "false"}
        if branch:
            params["branch"] = branch
        first_page = await self._async_sq_api(session, api, params)
        if first_page is None:
            return [], "the request failed"
        return await self._fetch_all_pages(session, api, params, "issues", key, first_page)

    async def _get_hotspot_list(self, session, key, branch):
        api = f"{self.sq_url}/api/hotspots/search"
        base_params = {"ps": PAGE_SIZE, "p": 1, "status": "TO_REVIEW"}
        if branch:
            base_params["branch"] = branch

        # Newer SonarQube Server names the parameter `project` and ignores
        # `projectKey`; older servers and SonarCloud need `projectKey`.
        params = {"project": key, **base_params}
        first_page, error, status = await self._request(session, api, params)
        if first_page is None and status == 400:
            params = {"projectKey": key, **base_params}
            first_page, retry_error, status = await self._request(session, api, params)
            # Keep both: either message may be the real one, depending on the server version.
            error = f"{error}; with projectKey: {retry_error}"
        if first_page is None:
            Logger.get_logger().error(f"SonarQube API error on /api/hotspots/search: {error}")
            return [], "the request failed"
        return await self._fetch_all_pages(session, api, params, "hotspots", key, first_page)

    @staticmethod
    def _has_code_location(finding):
        # The same test the AccuKnox backend uses. Without a code location the
        # backend identifies an issue by the "how to fix" part of its rule description.
        text_range = finding.get("textRange") or {}
        return text_range.get("startOffset") is not None and bool(text_range.get("endOffset"))

    async def _get_rule_description(self, session, rule_key):
        """Returns (description, request_failed); description is None if there is none."""
        params = {"key": rule_key}
        if self.sq_org:
            params["organization"] = self.sq_org
        data = await self._async_sq_api(session, f"{self.sq_url}/api/rules/show", params)
        if data is None:
            return None, True
        if "rule" not in data:
            return None, False
        rule = data["rule"]
        return rule.get("htmlDesc") or rule.get("descriptionSections", "No Description Available."), False

    async def _add_rule_descriptions(self, session, issues):
        """
        Fetch each rule's description once and add it to its issues. Returns an
        error if a failed request left an issue without the description that
        AccuKnox needs to identify it.
        """
        rule_keys = sorted({issue["rule"] for issue in issues})
        results = await asyncio.gather(*[self._get_rule_description(session, k) for k in rule_keys])
        result_by_rule = dict(zip(rule_keys, results))

        for issue in issues:
            description, request_failed = result_by_rule[issue["rule"]]
            if description is not None:
                issue["description"] = description
            elif request_failed and not self._has_code_location(issue):
                return (f"the description of rule {issue['rule']} could not be fetched, and issue "
                        f"{issue['key']} has no code location, so AccuKnox needs it to identify the issue")
        return None

    async def _get_hotspot_details(self, session, hotspot):
        data = await self._async_sq_api(session, f"{self.sq_url}/api/hotspots/show", {"hotspot": hotspot["key"]})
        if data and "rule" in data:
            rule = data["rule"]
            hotspot.update({
                "name": rule.get("name", "None"),
                "riskDescription": rule.get("riskDescription", "None"),
                "vulnerabilityDescription": rule.get("vulnerabilityDescription", "None"),
                "fixRecommendations": rule.get("fixRecommendations", "None"),
                "comments": data.get("comment", [])
            })
        return hotspot

    async def _get_snippet(self, session, issue):
        if "line" not in issue and "textRange" not in issue:
            return issue

        api = f"{self.sq_url}/api/sources/issue_snippets"
        params = {"issueKey": issue["key"]}
        try:
            data = await self._async_sq_api(session, api, params)
            component_key = issue.get("component")
            if data and component_key and component_key in data:
                component_data = data[component_key]

                # Build the full snippet
                fullSnippet = []
                for source in component_data.get("sources", []):
                    try:
                        line = source.get("line")
                        code = source.get("code")
                        if line is not None and code is not None:
                            space_count = len(code) - len(code.lstrip())
                            code = " " * space_count + code
                            fullSnippet.append({"line": line, "code": code})
                    except Exception:
                        # Log any errors while processing individual lines
                        Logger.get_logger().error(traceback.format_exc())
                # Add the snippet to the issue if it's not empty
                if fullSnippet:
                    issue["snippet"] = fullSnippet
        except Exception:
            Logger.get_logger().error(traceback.format_exc())
        return issue

    async def _process_issues(self, session, issues, is_hotspots=False):
        if is_hotspots:
            issues = await asyncio.gather(*[self._get_hotspot_details(session, i) for i in issues])
        snippet_tasks = [self._get_snippet(session, i) for i in issues]
        return await asyncio.gather(*snippet_tasks)

    def _incomplete(self, label, section, error):
        # Not logged here: the caller logs the returned message.
        message = (f"Not saving results for {label}: {section} incomplete ({error}). "
                   "Uploading them would mark the missing findings as fixed in AccuKnox.")
        return False, None, message

    async def _get_results_async(self, key, branch=None):
        """
        Fetch one branch and save it. Nothing is saved unless every issue and
        hotspot was fetched: a finding missing from an upload counts as fixed.
        Missing extra details (descriptions, snippets) only produce a warning.
        """
        label = f"{key} (branch {branch})" if branch else key
        async with aiohttp.ClientSession() as session:
            try:
                issues, error = await self._get_issue_list(session, key, branch)
                if error:
                    return self._incomplete(label, "issues", error)
                hotspots, error = await self._get_hotspot_list(session, key, branch)
                if error:
                    return self._incomplete(label, "hotspots", error)
                error = await self._add_rule_descriptions(session, issues)
                if error:
                    return self._incomplete(label, "issues", error)

                processed_issues = await self._process_issues(session, issues)
                processed_hotspots = await self._process_issues(session, hotspots, is_hotspots=True)

                issues_without_details = sum(1 for i in processed_issues if "description" not in i)
                hotspots_without_details = sum(1 for h in processed_hotspots if "name" not in h)
                if issues_without_details or hotspots_without_details:
                    Logger.get_logger().warning(
                        f"{label}: {issues_without_details} issue(s) and {hotspots_without_details} hotspot(s) "
                        "saved without their description; they are still matched correctly in AccuKnox."
                    )

                # Save results
                branch_suffix = f"-{branch.replace('/', '_')}" if branch else ""
                # sanitise only for filename (keep original key for API)
                safe_key = re.sub(r'[^A-Za-z0-9._-]', '_', key)

                issues_file = os.path.join(self.report_path, f"SQ-{safe_key}{branch_suffix}.json")
                with open(issues_file, "w") as f:
                    json.dump({"branch": branch, "issues": processed_issues, "hotspots": processed_hotspots}, f, indent=2)

                Logger.get_logger().info(
                    f"Saved {len(processed_issues)} issue(s) and {len(processed_hotspots)} hotspot(s) "
                    f"for {label} to {issues_file}"
                )
                return True, issues_file, "Success."
            except Exception as e:
                Logger.get_logger().error(f"Error fetching project {key}: {str(e)}")
                return False, None, str(e)

    async def list_branches(self, key):
        """
        Return the project's branches as dicts with "name" and "isMain".
        Raises RuntimeError if SonarQube can't list them (e.g. unknown project).
        """
        async with aiohttp.ClientSession() as session:
            response = await self._async_sq_api(session, f"{self.sq_url}/api/project_branches/list", {"project": key})
        if response is None:
            raise RuntimeError(f"Could not list the branches of {key}")
        branches = []
        for branch in response.get("branches", []):
            branches.append({"name": branch["name"], "isMain": bool(branch.get("isMain"))})
        return branches

    async def fetch_branch(self, key, branch):
        """
        Fetch one branch of one project and return the saved file's path.
        Raises RuntimeError, without saving anything, if any finding is missing.
        """
        ok, path, message = await self._get_results_async(key, branch)
        if not ok:
            raise RuntimeError(message)
        return path

    async def process_project(self, key):
        branch_api = f"{self.sq_url}/api/project_branches/list"
        async with aiohttp.ClientSession() as session:
            try:
                response = await self._async_sq_api(session, branch_api, {"project": key})
                branches = [b["name"] for b in response.get("branches", [])]
                results = []
                for branch in branches:
                    result = await self._get_results_async(key, branch)
                    if result[0]:
                        results.append(result[1])
                    else:
                        raise Exception(result[2])
                return results
            except Exception as e:
                Logger.get_logger().error(f"Error processing project {key}: {str(e)}")
                raise

    async def fetch_all(self):
        components_api = f"{self.sq_url}/api/components/search"
        params = {"qualifiers": "TRK", "ps": 500, "p": 1}
        if self.sq_org:
            params["organization"] = self.sq_org

        async with aiohttp.ClientSession() as session:
            try:
                response = await self._async_sq_api(session, components_api, params)
                total = response.get("paging", {}).get("total", 0)
                components = response.get("components", [])

                keys = [c["key"] for c in components if re.search(self.sq_projects, c["key"])]

                for p in range(2, (total // 500) + 2):
                    params["p"] = p
                    response = await self._async_sq_api(session, components_api, params)
                    for c in response.get("components", []):
                        if re.search(self.sq_projects, c["key"]):
                            keys.append(c["key"])

                if not keys:
                    return "No matching projects found."

                tasks = [asyncio.create_task(self.process_project(k)) for k in keys]
                results = await asyncio.gather(*tasks, return_exceptions=True)

                all_files = []
                for res in results:
                    if isinstance(res, list):
                        all_files.extend(res)
                    else:
                        Logger.get_logger().error(f"Project processing failed: {res}")
                        return f"Project processing failed: {res}"

                Logger.get_logger().info(f"Success! Data saved to {all_files}")
                return all_files
            except Exception as e:
                return f"An error occurred: {str(e)}"
