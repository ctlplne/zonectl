// SPDX-License-Identifier: BUSL-1.1

package web

import (
	"embed"
	"net/http"
)

//go:embed index.html style.css dist/app.js
var content embed.FS

func Serve(w http.ResponseWriter, r *http.Request) { http.FileServerFS(content).ServeHTTP(w, r) }
