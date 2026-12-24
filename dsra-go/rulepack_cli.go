// rulepack_cli.go —— WP9 AC-024：规则包 CLI（build/verify/status）。
//
// 用法：
//	DSRA-Go.exe -rulepack build -name <名称> -version <v> -files <a.json,b.json> -out <pkg.zip> -priv <私钥> [-pub <公钥>]
//	DSRA-Go.exe -rulepack verify -zip <pkg.zip> [-key <公钥>] [-rules <rules 目录>]
//	DSRA-Go.exe -rulepack status [-rules <rules 目录>]
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"dsra-go/crypto"
)

func runRulepackCLI(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "用法: -rulepack build|verify|status ...")
		return 2
	}
	switch args[0] {
	case "build":
		fs := flag.NewFlagSet("build", flag.ExitOnError)
		name := fs.String("name", "", "规则包名称")
		version := fs.String("version", "1.0.0", "包版本")
		files := fs.String("files", "", "逗号分隔规则文件列表")
		out := fs.String("out", "rulepack.zip", "输出 zip")
		priv := fs.String("priv", "", "签名私钥 PEM")
		pub := fs.String("pub", "", "随包公钥 PEM（可选）")
		_ = fs.Parse(args[1:])
		list := strings.Split(*files, ",")
		var cleaned []string
		for _, f := range list {
			if strings.TrimSpace(f) != "" {
				cleaned = append(cleaned, strings.TrimSpace(f))
			}
		}
		abs, err := crypto.BuildRulePackage(*name, *version, cleaned, *out, *priv, *pub, true, "")
		if err != nil {
			fmt.Fprintln(os.Stderr, "build 失败:", err)
			return 1
		}
		fmt.Println("OK:", abs)
		return 0
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		zipPath := fs.String("zip", "", "规则包 zip")
		key := fs.String("key", "", "公钥 PEM（可空 = 包内/信任锚）")
		rules := fs.String("rules", "rules", "rules 目录（信任锚定位）")
		_ = fs.Parse(args[1:])
		rep := crypto.VerifyRulePackage(*zipPath, *key, *rules+"/rulepack_public.pem")
		if rep.OK {
			fmt.Printf("OK: %s v%s（%d 文件，公钥 %s）\n",
				rep.Manifest.Name, rep.Manifest.PackageVersion, len(rep.Manifest.Files), rep.PublicKey)
			return 0
		}
		fmt.Fprintln(os.Stderr, "verify 失败:", strings.Join(rep.Errors, "；"))
		return 1
	case "status":
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		rules := fs.String("rules", "rules", "rules 目录")
		_ = fs.Parse(args[1:])
		st := crypto.RulePackageStatus(*rules)
		fmt.Printf("status: %+v\n", st)
		return 0
	default:
		fmt.Fprintln(os.Stderr, "未知子命令:", args[0])
		return 2
	}
}
