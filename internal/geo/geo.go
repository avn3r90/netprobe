package geo

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/showwin/speedtest-go/speedtest"
)

type Info struct {
	PublicIP        string    `json:"public_ip"`
	ISP             string    `json:"isp"`
	Country         string    `json:"country"`
	City            string    `json:"city"`
	Region          string    `json:"region"`
	Latitude        float64   `json:"latitude"`
	Longitude       float64   `json:"longitude"`
	NearestServer   string    `json:"nearest_server"`
	NearestSponsor  string    `json:"nearest_sponsor"`
	NearestDistance float64   `json:"nearest_distance_km"`
	NearestHost     string    `json:"nearest_host"`
	LastUpdated     time.Time `json:"last_updated"`
}

type Service struct {
	mu          sync.RWMutex
	current     Info
	httpClient  *http.Client
	speedClient *speedtest.Speedtest
}

func NewService() *Service {
	return &Service{
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				DialContext: (&net.Dialer{
					Timeout:   5 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				MaxIdleConns:        5,
				MaxIdleConnsPerHost: 2,
				IdleConnTimeout:     30 * time.Second,
			},
		},
		speedClient: speedtest.New(),
	}
}

func (s *Service) GetCurrent() Info {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.current
}

func (s *Service) Refresh() (Info, error) {
	info := Info{
		LastUpdated: time.Now(),
	}

	// 1. Try speedtest-go native discovery
	user, err := s.speedClient.FetchUserInfo()
	if err == nil && user != nil && user.IP != "" {
		info.PublicIP = user.IP
		info.ISP = user.Isp
		info.Country = user.Country
		if lat, err := strconv.ParseFloat(user.Lat, 64); err == nil {
			info.Latitude = lat
		}
		if lon, err := strconv.ParseFloat(user.Lon, 64); err == nil {
			info.Longitude = lon
		}
	} else {
		// Fallback to IP geolocation API
		if fbErr := s.fetchIPFallback(&info); fbErr != nil {
			log.Printf("[GEO] Warning: failed to fetch IP info: %v (fallback: %v)", err, fbErr)
		}
	}

	// 2. Discover nearest speedtest server
	serverList, err := s.speedClient.FetchServers()
	if err == nil && serverList != nil {
		targets, err := serverList.FindServer([]int{})
		if err == nil && len(targets) > 0 {
			top := targets[0]
			info.NearestServer = top.Name
			info.NearestSponsor = top.Sponsor
			info.NearestDistance = top.Distance
			info.NearestHost = top.Host
			if info.Country == "" {
				info.Country = top.Country
			}
			if info.City == "" {
				info.City = top.Name
			}
		}
	}

	// If city still blank, try to query ipwho.is for city details
	if info.City == "" || info.Region == "" {
		_ = s.fetchIPFallback(&info)
	}

	s.mu.Lock()
	s.current = info
	s.mu.Unlock()

	log.Printf("[GEO] Location updated: IP=%s, ISP=%s, City=%s, Nearest Server=%s (%.1f km away)",
		info.PublicIP, info.ISP, info.City, info.NearestServer, info.NearestDistance)

	return info, nil
}

type ipwhoisResponse struct {
	Success bool    `json:"success"`
	IP      string  `json:"ip"`
	Country string  `json:"country"`
	Region  string  `json:"region"`
	City    string  `json:"city"`
	Lat     float64 `json:"latitude"`
	Lon     float64 `json:"longitude"`
	ISP     struct {
		ISP string `json:"isp"`
		Org string `json:"org"`
	} `json:"connection"`
}

func (s *Service) fetchIPFallback(info *Info) error {
	resp, err := s.httpClient.Get("https://ipwho.is/")
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	var data ipwhoisResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 128*1024)).Decode(&data); err != nil {
		return err
	}

	if data.Success {
		if info.PublicIP == "" {
			info.PublicIP = data.IP
		}
		if info.ISP == "" {
			info.ISP = data.ISP.ISP
		}
		if info.Country == "" {
			info.Country = data.Country
		}
		if info.City == "" {
			info.City = data.City
		}
		if info.Region == "" {
			info.Region = data.Region
		}
		if info.Latitude == 0 {
			info.Latitude = data.Lat
		}
		if info.Longitude == 0 {
			info.Longitude = data.Lon
		}
		return nil
	}
	return fmt.Errorf("ipwho.is query unsuccessful")
}

func DetectDefaultGateway() string {
	if runtime.GOOS == "windows" {
		out, err := exec.Command("route", "print", "0.0.0.0").Output()
		if err == nil {
			re := regexp.MustCompile(`0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)`)
			matches := re.FindStringSubmatch(string(out))
			if len(matches) > 1 {
				return matches[1]
			}
		}
	} else {
		// Linux: try ip route or netstat
		out, err := exec.Command("sh", "-c", "ip route | awk '/default/ {print $3}'").Output()
		if err == nil {
			gw := strings.TrimSpace(string(out))
			if gw != "" {
				return gw
			}
		}
	}
	return "192.168.1.1"
}
