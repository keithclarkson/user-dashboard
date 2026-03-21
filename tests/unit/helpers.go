package userdashboard

import (
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/dgrijalva/jwt-go"
)

func GenerateJWTToken(userID uint64, secretKey string, expirationTime time.Duration) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"userID": userID,
		"exp":    time.Now().Add(expirationTime).Unix(),
	})

	return token.SignedString([]byte(secretKey))
}

func ExtractUserIDFromJWTToken(tokenString string, secretKey string) (uint64, error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(secretKey), nil
	})

	if err != nil {
		return 0, err
	}

	if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
		userID, err := strconv.ParseUint(claims["userID"].(string), 10, 64)
		if err != nil {
			return 0, err
		}
		return userID, nil
	}

	return 0, errors.New("invalid token")
}

func ParseQueryString(queryString string) map[string]string {
	pairs := strings.Split(queryString, "&")
	result := make(map[string]string)

	for _, pair := range pairs {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		keyValue := strings.SplitN(pair, "=", 2)
		if len(keyValue) != 2 {
			log.Printf("ignoring malformed query string pair: %s", pair)
			continue
		}
		result[keyValue[0]] = keyValue[1]
	}

	return result
}