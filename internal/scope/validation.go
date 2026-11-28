package scope

import (
	"fmt"
	"time"
)

func ValidateTimeWindows(windows []TimeWindow) error {
	if len(windows) > 100 {
		return fmt.Errorf("too many time windows")
	}
	for _, window := range windows {
		if len(window.Days) == 0 {
			return fmt.Errorf("time window must contain days")
		}
		seen := make(map[int]bool)
		for _, day := range window.Days {
			if day < 1 || day > 7 || seen[day] {
				return fmt.Errorf("invalid or duplicate weekday")
			}
			seen[day] = true
		}
		if _, err := time.LoadLocation(window.TZ); err != nil {
			return fmt.Errorf("invalid time window location")
		}
		if _, err := minutesOfDay(window.Start); err != nil {
			return err
		}
		if _, err := minutesOfDay(window.End); err != nil {
			return err
		}
	}
	return nil
}
