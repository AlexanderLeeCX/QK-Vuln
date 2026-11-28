package api

import (
	"bufio"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/qk-vuln/qk-vuln/internal/asset"
	"github.com/qk-vuln/qk-vuln/internal/auth"
)

type AssetHandler struct {
	service *asset.Service
}

func (handler *AssetHandler) create(c *gin.Context) {
	var input asset.CreateInput
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid asset request")
		return
	}
	item, err := handler.service.Create(input, "MANUAL", auth.CurrentPrincipal(c).User.ID)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	audit(c, "CREATE", "asset", item.ID, gin.H{"asset_type": item.AssetType, "asset_value": item.AssetValue})
	respondData(c, http.StatusCreated, item)
}

func (handler *AssetHandler) list(c *gin.Context) {
	page, pageSize := pageParameters(c)
	projectID, _ := strconv.ParseInt(c.Query("project_id"), 10, 64)
	items, total, err := handler.service.List(c.Query("type"), c.Query("keyword"), c.Query("scope_status"), projectID, page, pageSize)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	respondList(c, items, total, page, pageSize)
}

func (handler *AssetHandler) get(c *gin.Context) {
	id, ok := idParameter(c)
	if !ok {
		return
	}
	item, err := handler.service.Get(id)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	respondData(c, http.StatusOK, item)
}

func (handler *AssetHandler) update(c *gin.Context) {
	id, ok := idParameter(c)
	if !ok {
		return
	}
	var input asset.UpdateInput
	if err := c.ShouldBindJSON(&input); err != nil {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "invalid asset request")
		return
	}
	item, err := handler.service.Update(id, input)
	if err != nil {
		respondServiceError(c, err)
		return
	}
	audit(c, "UPDATE", "asset", item.ID, nil)
	respondData(c, http.StatusOK, item)
}

func (handler *AssetHandler) delete(c *gin.Context) {
	id, ok := idParameter(c)
	if !ok {
		return
	}
	if err := handler.service.Delete(id); err != nil {
		respondServiceError(c, err)
		return
	}
	audit(c, "DELETE", "asset", id, nil)
	c.Status(http.StatusNoContent)
}

func (handler *AssetHandler) importAssets(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 2<<20)
	file, header, err := c.Request.FormFile("file")
	if err != nil {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "a TXT or CSV file is required")
		return
	}
	defer file.Close()
	values, err := readAssetFile(file, filepath.Ext(header.Filename))
	if err != nil {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
		return
	}
	if len(values) == 0 || len(values) > 1000 {
		respondError(c, http.StatusBadRequest, "INVALID_ARGUMENT", "import must contain 1 to 1000 targets")
		return
	}
	type result struct {
		Value  string `json:"value"`
		ID     int64  `json:"id,omitempty"`
		Status string `json:"status"`
		Reason string `json:"reason,omitempty"`
	}
	results := make([]result, 0, len(values))
	created := 0
	for _, value := range values {
		item, err := handler.service.Create(asset.CreateInput{Value: value}, "IMPORT", auth.CurrentPrincipal(c).User.ID)
		entry := result{Value: value, Status: "CREATED"}
		if err != nil {
			entry.Status = "FAILED"
			entry.Reason = err.Error()
		} else {
			entry.ID = item.ID
			created++
		}
		results = append(results, entry)
	}
	audit(c, "IMPORT", "asset", 0, gin.H{"total": len(values), "created": created})
	respondData(c, http.StatusOK, gin.H{"total": len(values), "created": created, "failed": len(values) - created, "items": results})
}

func readAssetFile(reader io.Reader, extension string) ([]string, error) {
	var values []string
	seen := make(map[string]bool)
	appendValue := func(value string) {
		value = strings.TrimSpace(strings.TrimPrefix(value, "\ufeff"))
		if value == "" || strings.HasPrefix(value, "#") || strings.EqualFold(value, "asset") || strings.EqualFold(value, "asset_value") || seen[value] {
			return
		}
		seen[value] = true
		values = append(values, value)
	}
	if strings.EqualFold(extension, ".csv") {
		csvReader := csv.NewReader(reader)
		csvReader.FieldsPerRecord = -1
		for {
			record, err := csvReader.Read()
			if err == io.EOF {
				break
			}
			if err != nil || len(record) == 0 {
				return nil, fmt.Errorf("invalid CSV file")
			}
			appendValue(record[0])
		}
		return values, nil
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 64*1024)
	for scanner.Scan() {
		appendValue(scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read import file")
	}
	return values, nil
}
