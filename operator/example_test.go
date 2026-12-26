package operator_test

import (
	"context"
	"fmt"

	"github.com/gatework/swtele/operator"
)

func ExampleOperationsForEnvironment() {
	for _, task := range operator.OperationsForEnvironment("lab", "/var/lib/swtele/lab/artifacts") {
		if task.ID == "swtele.locate" {
			fmt.Println(task.ID, task.Effect)
		}
	}
	// Output: swtele.locate read
}

func ExampleTraceCollection() {
	result, err := operator.TraceCollection(context.Background(), operator.TraceCollectionRequest{
		DBPath:       "lab.sqlite",
		CollectionID: "original",
		Source:       "192.0.2.101",
		Destination:  "192.0.2.102",
		SrcVRF:       "clients",
		DstVRF:       "services",
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(result.Status, len(result.Members), len(result.Issues))
}
