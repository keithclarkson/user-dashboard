package user_dashboard

import (
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"time"

	"github.com/dgrijalva/jwt-go"
	"github.com/google/uuid"
	"github.com/spf13/viper"
)

const (
	secretKey = "secret_key_here"
)

func GenerateUUID() string {
	uuid := uuid.New()
	return uuid.String()
}

func GenerateRandomString(length int) string {
	rand.Seed(time.Now().UnixNano())
	letterRunes := []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
	b := make([]rune, length)
	for i := range b {
		b[i] = letterRunes[rand.Intn(len(letterRunes))]
	}
	return string(b)
}

func GenerateToken(userID string) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"userID": userID,
		"exp":    time.Now().Add(time.Hour * 72).Unix(),
	})
	return token.SignedString([]byte(secretKey))
}

func ValidateToken(tokenString string) (string, error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		return []byte(secretKey), nil
	})
	if err!= nil {
		return "", err
	}
	if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
		userID, ok := claims["userID"].(string)
		if!ok {
			return "", errors.New("invalid token")
		}
		return userID, nil
	}
	return "", errors.New("invalid token")
}

func SendEmail(to string, subject string, body string) error {
	mailer := viper.GetString("mailer")
	if mailer == "" {
		return errors.New("mailer not configured")
	}
	return http.Get(fmt.Sprintf("%s/send-email?to=%s&subject=%s&body=%s", mailer, to, subject, body))
}

func LogError(err error) {
	log.Printf("Error: %v", err)
}