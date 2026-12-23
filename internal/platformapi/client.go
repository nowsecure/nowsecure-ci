package platformapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	types "github.com/oapi-codegen/runtime/types"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/mock"
)

type LoggingDoer struct {
	client *http.Client
}

func (ld *LoggingDoer) Do(req *http.Request) (*http.Response, error) {
	zerolog.Ctx(req.Context()).Debug().Str("Host", req.URL.Host).Str("Path", req.URL.Path).Str("Query", req.URL.RawQuery).Msg("Platform request")
	resp, err := ld.client.Do(req)
	if resp != nil {
		zerolog.Ctx(req.Context()).Debug().Str("Status", resp.Status).Msg("Platform response")
	}
	return resp, err
}

type TestRequestDoer struct {
	mock.Mock
}

func (c *TestRequestDoer) Do(req *http.Request) (*http.Response, error) {
	arg := c.Called(req)
	return arg.Get(0).(*http.Response), arg.Error(1)
}

type Config struct {
	Host      string
	UserAgent string
	Token     string
}

func ClientFromConfig(config Config, doer HttpRequestDoer) (*ClientWithResponses, error) {
	if doer == nil {
		doer = &LoggingDoer{&http.Client{}}
	}

	return NewClientWithResponses(config.Host,
		WithRequestEditorFn(func(ctx context.Context, req *http.Request) error {
			req.Header.Add("User-Agent", config.UserAgent)
			req.Header.Add("Authorization", "Bearer "+config.Token)
			return nil
		}), WithHTTPClient(doer))
}

type TriggerAssessmentParams struct {
	PackageName  string
	Group        types.UUID
	AnalysisType string
	Platform     string
}

func TriggerAssessment(ctx context.Context, client ClientWithResponsesInterface, p TriggerAssessmentParams) (*PostAppPlatformPackageAssessmentResponse, error) {
	response, err := client.PostAppPlatformPackageAssessmentWithResponse(
		ctx,
		PostAppPlatformPackageAssessmentParamsPlatform(p.Platform),
		p.PackageName,
		&PostAppPlatformPackageAssessmentParams{
			Group:                   &p.Group,
			AppstoreDownload:        nil,
			Failfast:                Ptr(true),
			AnalysisType:            (*PostAppPlatformPackageAssessmentParamsAnalysisType)(&p.AnalysisType),
			HideSensitiveDataValues: Ptr(false),
		},
	)
	if err != nil {
		return nil, err
	}

	if response.HTTPResponse.StatusCode >= 400 && response.HTTPResponse.StatusCode < 500 {
		return nil, statusError(response.HTTPResponse, response.JSON4XX)
	}

	if response.HTTPResponse.StatusCode >= 500 {
		return nil, statusError(response.HTTPResponse, response.JSON5XX)
	}

	return response, nil
}

type UploadFileParams struct {
	AnalysisType string
	Group        types.UUID
	File         *os.File
}

func UploadFile(ctx context.Context, client ClientWithResponsesInterface, p UploadFileParams) (*PostBuild2XXJSONResponseBody1, error) {
	params := &PostBuildParams{
		AnalysisType:            (*PostBuildParamsAnalysisType)(&p.AnalysisType),
		Group:                   &p.Group,
		Assessment:              Ptr(true),
		Version:                 nil,
		HideSensitiveDataValues: Ptr(false),
	}

	if p.AnalysisType == "full" {
		params.AnalysisType = nil
	}

	response, err := client.PostBuildWithBodyWithResponse(ctx, params,
		"application/octet-stream", p.File)
	if err != nil {
		return nil, err
	}

	if response.HTTPResponse.StatusCode >= 400 && response.HTTPResponse.StatusCode < 500 {
		return nil, statusError(response.HTTPResponse, response.JSON4XX)
	}

	if response.HTTPResponse.StatusCode >= 500 {
		return nil, statusError(response.HTTPResponse, response.JSON5XX)
	}

	// NOTE: if the assessment build param gets changed to 'false' then handle PostBuild2XXJSONResponseBody0 as well
	buildResponse := PostBuild2XXJSONResponseBody1{}

	err = json.Unmarshal(response.Body, &buildResponse)

	return &buildResponse, err
}

func GetAppList(ctx context.Context, client ClientWithResponsesInterface, p GetAppParams) ([]LabApp, error) {
	response, err := client.GetAppWithResponse(ctx, &p)
	if err != nil {
		return nil, err
	}

	if response.HTTPResponse.StatusCode >= 400 && response.HTTPResponse.StatusCode < 500 {
		return nil, statusError(response.HTTPResponse, response.JSON4XX)
	}

	if response.HTTPResponse.StatusCode >= 500 {
		return nil, statusError(response.HTTPResponse, response.JSON5XX)
	}

	return *response.JSON2XX, nil
}

type GetAssessmentParams struct {
	Platform    string
	PackageName string
	TaskId      float64
	Group       types.UUID
}

// TODO impl these on clientWithResponses
func GetAssessment(ctx context.Context, client ClientWithResponsesInterface, p GetAssessmentParams) (*GetAppPlatformPackageAssessmentTaskResponse, error) {
	resp, err := client.GetAppPlatformPackageAssessmentTaskWithResponse(
		ctx,
		GetAppPlatformPackageAssessmentTaskParamsPlatform(p.Platform),
		p.PackageName,
		//TODO: This cast should really not have to happen
		int64(p.TaskId),
		&GetAppPlatformPackageAssessmentTaskParams{Group: Ptr(p.Group.String())},
	)
	if err != nil {
		return nil, err
	}

	if resp.HTTPResponse.StatusCode >= 400 && resp.HTTPResponse.StatusCode < 500 {
		return nil, statusError(resp.HTTPResponse, resp.JSON4XX)
	}

	if resp.HTTPResponse.StatusCode >= 500 {
		return nil, statusError(resp.HTTPResponse, resp.JSON5XX)
	}

	return resp, nil
}

func GetFindings(ctx context.Context, client ClientWithResponsesInterface, task float64) (*[]GetAssessmentTaskFindings_2XX_Item, error) {
	resp, err := client.GetAssessmentTaskFindingsWithResponse(
		ctx,
		//TODO: This cast should really not have to happen
		int64(task),
		nil,
	)
	if err != nil {
		return nil, err
	}

	if resp.HTTPResponse.StatusCode >= 400 && resp.HTTPResponse.StatusCode < 500 {
		return nil, statusError(resp.HTTPResponse, resp.JSON4XX)
	}

	if resp.HTTPResponse.StatusCode >= 500 {
		return nil, statusError(resp.HTTPResponse, resp.JSON5XX)
	}

	return resp.JSON2XX, nil
}

func CancelAssessment(ctx context.Context, client ClientWithResponsesInterface, platform, packageName string, task float64) error {
	resp, err := client.PostAppPlatformPackageAssessmentTaskCancelWithResponse(
		ctx,
		PostAppPlatformPackageAssessmentTaskCancelParamsPlatform(platform),
		packageName,
		int64(task),
	)
	if err != nil {
		return err
	}

	if resp.HTTPResponse.StatusCode >= 400 && resp.HTTPResponse.StatusCode < 500 {
		return statusError(resp.HTTPResponse, resp.JSON4XX)
	}

	if resp.HTTPResponse.StatusCode >= 500 {
		return statusError(resp.HTTPResponse, resp.JSON5XX)
	}

	return nil
}

// CancelAssessmentByTask cancels an assessment from its task ID alone, for callers that do not
// know the assessment's platform and package.
func CancelAssessmentByTask(ctx context.Context, client ClientWithResponsesInterface, task float64) error {
	resp, err := client.PostAppAssessmentTaskTaskCancelWithResponse(ctx, int64(task))
	if err != nil {
		return err
	}

	if resp.HTTPResponse.StatusCode >= 400 && resp.HTTPResponse.StatusCode < 500 {
		return statusError(resp.HTTPResponse, resp.JSON4XX)
	}

	if resp.HTTPResponse.StatusCode >= 500 {
		return statusError(resp.HTTPResponse, resp.JSON5XX)
	}

	return nil
}

// DownloadSBOM returns the assessment's CycloneDX SBOM as JSON. The body is returned as sent
// rather than decoded, so a field the generated types don't expect cannot fail the download.
func DownloadSBOM(ctx context.Context, client ClientWithResponsesInterface, ref types.UUID) ([]byte, error) {
	raw, err := asRawClient(client)
	if err != nil {
		return nil, err
	}

	resp, err := raw.GetAssessmentRefCyclonedx(ctx, ref, &GetAssessmentRefCyclonedxParams{Format: Ptr(Json)})
	if err != nil {
		return nil, err
	}

	var body json.RawMessage
	if err := decodeLoose(resp, &body); err != nil {
		return nil, err
	}
	return body, nil
}

// DownloadReportPDF returns the assessment report as a PDF. The platform also serves
// report.json and report.html, but both are deprecated aliases that return the same PDF.
func DownloadReportPDF(ctx context.Context, client ClientWithResponsesInterface, ref types.UUID) ([]byte, error) {
	resp, err := client.GetAssessmentRefReportPdfWithResponse(ctx, ref)
	if err != nil {
		return nil, err
	}

	if resp.HTTPResponse.StatusCode >= 400 && resp.HTTPResponse.StatusCode < 500 {
		return nil, statusError(resp.HTTPResponse, resp.JSON4XX)
	}

	if resp.HTTPResponse.StatusCode >= 500 {
		return nil, statusError(resp.HTTPResponse, resp.JSON5XX)
	}

	return resp.Body, nil
}

// statusError avoids returning a typed nil when an error response has no JSON body. A
// LabRouteError that carries its own status is returned as is; otherwise the HTTP status is
// kept so HTTPStatus can report it.
func statusError(resp *http.Response, labErr *LabRouteError) error {
	if labErr != nil {
		if _, err := labErr.StatusCode(); err == nil {
			return labErr
		}
		return &responseError{code: resp.StatusCode, err: fmt.Errorf("%s: %w", resp.Status, labErr)}
	}
	return &responseError{code: resp.StatusCode, err: fmt.Errorf("unexpected response status %s", resp.Status)}
}

// responseError is an error response whose body doesn't say which HTTP status it was.
type responseError struct {
	code int
	err  error
}

func (e *responseError) Error() string { return e.err.Error() }

func (e *responseError) Unwrap() error { return e.err }

// HTTPStatus returns the HTTP status of an error response returned by this package. For a
// LabRouteError that carries its own status, that status is returned, even if the HTTP
// response's status differs.
func HTTPStatus(err error) (int, bool) {
	var respErr *responseError
	if errors.As(err, &respErr) {
		return respErr.code, true
	}
	var labErr *LabRouteError
	if errors.As(err, &labErr) {
		if code, err := labErr.StatusCode(); err == nil {
			return code, true
		}
	}
	return 0, false
}

// UserSummary is the subset of a user that callers need. The full generated UserModel is
// not used because its timestamp fields fail to decode when the API sends empty strings.
type UserSummary struct {
	Ref              types.UUID `json:"ref"`
	Name             string     `json:"name"`
	Email            *string    `json:"email"`
	Username         *string    `json:"username"`
	IsServiceAccount bool       `json:"is_service_account"`
}

// OrganizationSummary is the subset of an organization that callers need; see UserSummary.
type OrganizationSummary struct {
	Ref  types.UUID `json:"ref"`
	Name string     `json:"name"`
}

// rawClient is the generated client's non-parsing request methods, which ClientWithResponses
// exposes through its embedded ClientInterface.
type rawClient interface {
	GetAccountUserRef(ctx context.Context, ref types.UUID, reqEditors ...RequestEditorFn) (*http.Response, error)
	GetMyOrganization(ctx context.Context, reqEditors ...RequestEditorFn) (*http.Response, error)
	GetAssessmentRefCyclonedx(ctx context.Context, ref types.UUID, params *GetAssessmentRefCyclonedxParams, reqEditors ...RequestEditorFn) (*http.Response, error)
}

func asRawClient(client ClientWithResponsesInterface) (rawClient, error) {
	raw, ok := client.(rawClient)
	if !ok {
		return nil, errors.New("platform client does not support raw requests")
	}
	return raw, nil
}

// decodeLoose decodes only the fields declared on out, so unrelated malformed fields in the
// response do not cause a failure.
func decodeLoose(resp *http.Response, out any) error {
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	if resp.StatusCode >= 400 {
		labErr := &LabRouteError{}
		if json.Unmarshal(body, labErr) != nil {
			labErr = nil
		}
		return statusError(resp, labErr)
	}

	return json.Unmarshal(body, out)
}

func GetUser(ctx context.Context, client ClientWithResponsesInterface, ref types.UUID) (*UserSummary, error) {
	raw, err := asRawClient(client)
	if err != nil {
		return nil, err
	}

	resp, err := raw.GetAccountUserRef(ctx, ref)
	if err != nil {
		return nil, err
	}

	user := &UserSummary{}
	return user, decodeLoose(resp, user)
}

func GetMyOrganization(ctx context.Context, client ClientWithResponsesInterface) (*OrganizationSummary, error) {
	raw, err := asRawClient(client)
	if err != nil {
		return nil, err
	}

	resp, err := raw.GetMyOrganization(ctx)
	if err != nil {
		return nil, err
	}

	org := &OrganizationSummary{}
	return org, decodeLoose(resp, org)
}
