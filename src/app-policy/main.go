// Reads AdGuard's per-app settings and emits exceptions for the Box web bridge.
package main

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
)

type preferenceMap struct {
	XMLName xml.Name `xml:"map"`
	Strings []struct {
		Name  string `xml:"name,attr"`
		Value string `xml:",chardata"`
	} `xml:"string"`
}

type filteringPermission struct {
	PackageNames       []string `json:"packageNames"`
	FilterTraffic      *bool    `json:"filterTraffic"`
	BlockAds           *bool    `json:"blockAds"`
	FilterHTTPSTraffic *bool    `json:"filterHttpsTraffic"`
}

func permissions(path string) ([]filteringPermission, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var prefs preferenceMap
	if err := xml.NewDecoder(file).Decode(&prefs); err != nil {
		return nil, err
	}
	for _, entry := range prefs.Strings {
		if entry.Name == "filtering_permissions_list" {
			var rules []filteringPermission
			if err := json.Unmarshal([]byte(entry.Value), &rules); err != nil {
				return nil, fmt.Errorf("invalid AdGuard filtering permissions")
			}
			if rules == nil {
				return nil, fmt.Errorf("missing AdGuard filtering permissions array")
			}
			return rules, nil
		}
	}
	return []filteringPermission{}, nil
}

func packageUIDs(path string) (map[string]int, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	uids := make(map[string]int)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		uid, err := strconv.Atoi(fields[1])
		if err == nil && uid > 0 {
			uids[fields[0]] = uid
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(uids) == 0 {
		return nil, fmt.Errorf("Android package UID list is empty")
	}
	return uids, nil
}

func disabled(value *bool) bool {
	return value != nil && !*value
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: app-policy ADGUARD_PREFS PACKAGES_LIST")
	}
	perms, err := permissions(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	uids, err := packageUIDs(os.Args[2])
	if err != nil {
		log.Fatal(err)
	}

	// Full routing exclusions remain in the firewall-derived provider.
	// If packages share a UID, use the broader exception for that UID.
	exceptions := make(map[int]bool)
	for _, permission := range perms {
		if disabled(permission.FilterTraffic) || !disabled(permission.FilterHTTPSTraffic) {
			continue
		}
		for _, name := range permission.PackageNames {
			if uid, installed := uids[name]; installed {
				exceptions[uid] = exceptions[uid] || disabled(permission.BlockAds)
			}
		}
	}

	if len(exceptions) == 0 {
		fmt.Println("payload: []")
		return
	}
	sorted := make([]int, 0, len(exceptions))
	for uid := range exceptions {
		sorted = append(sorted, uid)
	}
	sort.Ints(sorted)
	fmt.Println("payload:")
	for _, uid := range sorted {
		if exceptions[uid] {
			fmt.Printf("  - UID,%d\n", uid)
		} else {
			fmt.Printf("  - AND,((UID,%d),(DST-PORT,443))\n", uid)
		}
	}
}
