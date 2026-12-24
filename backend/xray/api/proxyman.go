package api

import (
	"context"
	"github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
)

func (x *XrayHandler) AlertInbound(ctx context.Context, tag string, operation *serial.TypedMessage) error {
	client := *x.HandlerServiceClient
	_, err := client.AlterInbound(ctx, &command.AlterInboundRequest{Tag: tag, Operation: operation})
	if err != nil {
		return err
	}
	return nil
}

func (x *XrayHandler) AlertOutbound(ctx context.Context, tag string, operation *serial.TypedMessage) error {
	client := *x.HandlerServiceClient
	_, err := client.AlterOutbound(ctx, &command.AlterOutboundRequest{Tag: tag, Operation: operation})
	if err != nil {
		return err
	}
	return nil
}

func (x *XrayHandler) AddInboundUser(ctx context.Context, tag string, user Account) error {
	// Create the AddUserOperation message
	account, err := user.Message()
	if err != nil {
		return err
	}
	operation, err := ToTypedMessage(&command.AddUserOperation{
		User: &protocol.User{
			Level:   user.GetLevel(),
			Email:   user.GetEmail(),
			Account: account,
		},
	})
	if err != nil {
		return err
	}

	// Call the AlterInbound method with the AddUserOperation message
	return x.AlertInbound(ctx, tag, operation)
}

// InboundUserAbsent distinguishes a failed lookup from a confirmed live user.
func (x *XrayHandler) InboundUserAbsent(ctx context.Context, tag, email string) (absent, confirmed bool) {
	if email == "" || ctx.Err() != nil {
		return false, false
	}
	result, err := (*x.HandlerServiceClient).GetInboundUsers(ctx, &command.GetInboundUserRequest{Tag: tag, Email: email})
	if err != nil {
		return false, false
	}
	// Xray's nil entry for a missing email decodes as an empty user.
	users := result.GetUsers()
	return len(users) == 0 || (len(users) == 1 && users[0].GetEmail() == "" && users[0].GetAccount() == nil), true
}

// InboundEmails lists the users an inbound of the running core holds.
func (x *XrayHandler) InboundEmails(ctx context.Context, tag string) (map[string]struct{}, error) {
	result, err := (*x.HandlerServiceClient).GetInboundUsers(ctx, &command.GetInboundUserRequest{Tag: tag})
	if err != nil {
		return nil, err
	}
	emails := make(map[string]struct{}, len(result.GetUsers()))
	for _, user := range result.GetUsers() {
		if user.GetEmail() != "" {
			emails[user.GetEmail()] = struct{}{}
		}
	}
	return emails, nil
}

func (x *XrayHandler) RemoveInboundUser(ctx context.Context, tag, email string) error {
	operation, err := ToTypedMessage(&command.RemoveUserOperation{
		Email: email,
	})
	if err != nil {
		return err
	}

	// Call the AlterInbound method with the AddUserOperation message
	return x.AlertInbound(ctx, tag, operation)
}

func (x *XrayHandler) AddOutboundUser(ctx context.Context, tag string, user Account) error {
	// Create the AddUserOperation message
	account, err := user.Message()
	if err != nil {
		return err
	}
	operation, err := ToTypedMessage(&command.AddUserOperation{
		User: &protocol.User{
			Level:   user.GetLevel(),
			Email:   user.GetEmail(),
			Account: account,
		},
	})
	if err != nil {
		return err
	}

	// Call the AlterInbound method with the AddUserOperation message
	return x.AlertOutbound(ctx, tag, operation)
}

func (x *XrayHandler) RemoveOutboundUser(ctx context.Context, tag, email string) error {
	operation, err := ToTypedMessage(&command.RemoveUserOperation{
		Email: email,
	})
	if err != nil {
		return err
	}

	// Call the AlterInbound method with the AddUserOperation message
	return x.AlertOutbound(ctx, tag, operation)
}
