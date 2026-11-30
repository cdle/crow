package tunnel

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"crow/internal/releases"
	"crow/internal/updater"
)

type releaseResolver interface {
	Resolve(context.Context, string, string, string) (releases.Asset, error)
}

var releaseTag = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

func (s *Server) requestUpgrade(ctx context.Context, id, tag string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return errors.New("B is stopping")
	}
	tag = strings.TrimSpace(tag)
	if tag != "" && !releaseTag.MatchString(tag) {
		return errors.New("版本必须是 v 开头的语义版本标签")
	}
	node, known := s.dashboard.Node(id)
	if !known {
		return errors.New("node not found")
	}
	if !node.UpgradeSupported || node.GOOS == "" || node.GOARCH == "" {
		return errors.New("节点当前版本尚不支持远程升级，请先安装支持升级的客户端")
	}
	if tag != "" && tag == node.BuildVersion {
		return errors.New("节点已运行指定版本")
	}
	select {
	case s.upgradeSlots <- struct{}{}:
	default:
		return errors.New("版本解析任务较多，请稍后重试")
	}
	job, err := s.dashboard.BeginUpgrade(id, tag)
	if err != nil {
		<-s.upgradeSlots
		return err
	}
	// Completion is durable and belongs to the server lifetime, not the HTTP
	// request. A browser disconnect cannot leave a permanent resolving job.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() { <-s.upgradeSlots }()
		asset, err := s.releaseResolver.Resolve(s.ctx, tag, node.GOOS, node.GOARCH)
		if err == nil && asset.Version == node.BuildVersion {
			err = errors.New("节点已运行该发布版本")
		}
		if err == nil {
			err = s.dashboard.QueueUpgrade(id, updater.Command{ID: job, Version: asset.Version, URL: asset.URL, SHA256: asset.SHA256, GOOS: asset.GOOS, GOARCH: asset.GOARCH})
		}
		if err != nil {
			if saveErr := s.dashboard.SetUpgradeResult(id, updater.Result{ID: job, Version: tag, Status: "error", Error: err.Error()}); saveErr != nil {
				s.log.Error("persist upgrade resolution error", "id", id, "error", fmt.Sprint(saveErr))
			}
		}
	}()
	return nil
}
