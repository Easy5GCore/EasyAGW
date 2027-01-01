// Package haprod names EasyAGW to the shared HA module (EasyCore-HA): its
// directories, units and files. Importing it configures the module.
package haprod

import "github.com/Easy5GCore/EasyCore-HA/hanode"

// Product is EasyAGW: no database, so nothing to dump and no accounts to
// copy.
var Product = hanode.Product{Name: "easyagw", Display: "EasyAGW", Databases: nil, CopyAccounts: false}

func init() {
	if err := hanode.Configure(Product); err != nil {
		panic("EasyAGW HA product: " + err.Error())
	}
}
